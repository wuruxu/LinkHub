#define G_LOG_DOMAIN "nmctl-ui"
#include "nmctl.h"
#include "status.h"
#include <locale.h>
#include <gtk/gtk.h>
#include <string.h>

typedef struct { guint64 rx,tx; guint connected; gint64 time,generation; double up,down; gboolean has_rates; } Sample;
typedef struct {
    GtkApplication *application; GtkWidget *window,*summary,*status,*list,*uplink_label,*scroll;
    GdkFrameClock *restore_clock;
    gulong restore_handler;
    double scroll_value;
    gboolean scroll_to_focus;
    NMClient *nm; GDBusProxy *proxy; GHashTable *enabled,*vpn,*samples,*routes,*logged_rows,*applied;
    GHashTable *collapsed_shares,*device_views,*group_views;
    GtkWidget *empty_state,*settings_list,*settings_message,*settings_box;
    GVariant *services,*uplink_settings,*vpn_settings;
    GHashTable *offline_devices;
    gboolean settings_available;
    gboolean state_inflight,state_pending,applied_known;
    gint64 last_state_at;
    gboolean scanning,changing,demo,daemon_busy,daemon_available; guint timer;
    char *daemon_message;
    GVariant *shares_snapshot;
    GVariant *exit4,*exit6;
    gint64 shares_at,routes_at;
    guint64 client_request,last_server_request;
    char *last_state_log;
} Ui;
typedef struct { Ui *ui; char *iface,*mac; gboolean enable; } Toggle;
typedef struct { Ui *ui; char *key; GtkWidget *body,*arrow; } ShareToggle;
static gboolean refresh(gpointer data);
static void get_state(Ui *u);
static void status(Ui *u,const char *text) { gtk_label_set_text(GTK_LABEL(u->status),text ?: ""); }
static void restore_scroll(GdkFrameClock *clock,gpointer data) {
    Ui *u=data;
    /* Layout has updated the scroll range; GtkAdjustment clamps on shrink. */
    gtk_adjustment_set_value(gtk_scrolled_window_get_vadjustment(GTK_SCROLLED_WINDOW(u->scroll)),u->scroll_value);
    GtkWidget *viewport=gtk_scrolled_window_get_child(GTK_SCROLLED_WINDOW(u->scroll));
    if (GTK_IS_VIEWPORT(viewport)) gtk_viewport_set_scroll_to_focus(GTK_VIEWPORT(viewport),u->scroll_to_focus);
    g_signal_handler_disconnect(clock,u->restore_handler);
    u->restore_handler=0;
    g_clear_object(&u->restore_clock);
}
static GtkWidget *find_focus_key(GtkWidget *widget,const char *key) {
    if (!g_strcmp0(g_object_get_data(G_OBJECT(widget),"nmctl-focus-key"),key)) return widget;
    for (GtkWidget *child=gtk_widget_get_first_child(widget);child;child=gtk_widget_get_next_sibling(child)) {
        GtkWidget *match=find_focus_key(child,key); if (match) return match;
    }
    return NULL;
}
static GtkWidget *label(const char *text,const char *css) {
    GtkWidget *l=gtk_label_new(text); gtk_label_set_xalign(GTK_LABEL(l),0);
    gtk_label_set_wrap(GTK_LABEL(l),TRUE);
    if (css) gtk_widget_add_css_class(l,css);
    return l;
}
static void install_badge_style(GdkDisplay *display) {
    static const char css[]=
        ".nmctl-route-badge { border-radius: 999px; padding: 3px 10px; font-size: 0.9em; font-weight: 600; }"
        ".nmctl-route-direct { color: #15803d; background-color: #dcfce7; }"
        ".nmctl-route-vpn { color: #1d4ed8; background-color: #dbeafe; }"
        ".nmctl-route-unknown { color: #4b5563; background-color: #f3f4f6; }"
        ".nmctl-route-warning { color: #9a3412; background-color: #ffedd5; }"
        ".nmctl-share-toggle { padding: 0; min-height: 32px; }"
        ".nmctl-device-row { padding: 14px 0; }"
        ".nmctl-device-row:hover { background-color: alpha(currentColor, 0.09); }";
    g_autoptr(GtkCssProvider) provider=gtk_css_provider_new();
#if GTK_CHECK_VERSION(4,12,0)
    gtk_css_provider_load_from_string(provider,css);
#else
    gtk_css_provider_load_from_data(provider,css,-1);
#endif
    gtk_style_context_add_provider_for_display(display,GTK_STYLE_PROVIDER(provider),GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
}
static GtkWidget *route_badge(const char *mode) {
    const char *text=status_mode_label(mode),*style="nmctl-route-unknown";
    if (!g_strcmp0(mode,"direct")) style="nmctl-route-direct";
    else if (!g_strcmp0(mode,"vpn")) style="nmctl-route-vpn";
    else if (!g_strcmp0(mode,"mixed") || !g_strcmp0(mode,"pending") || !g_strcmp0(mode,"other")) style="nmctl-route-warning";
    GtkWidget *badge=gtk_label_new(text);
    gtk_widget_set_valign(badge,GTK_ALIGN_CENTER);
    gtk_widget_add_css_class(badge,"nmctl-route-badge"); gtk_widget_add_css_class(badge,style);
    return badge;
}
static void toggle_free(gpointer data,GClosure *closure) {
    (void)closure; Toggle *t=data; g_free(t->iface); g_free(t->mac); g_free(t);
}
static void settings_update(Ui *u,GVariant *state);
static void read_offline_devices(Ui *u,GVariant *state) {
    g_clear_pointer(&u->offline_devices,g_hash_table_unref);
    gboolean supported=FALSE;
    if (!state || !g_variant_lookup(state,"CanForgetOffline","b",&supported) || !supported) return;
    g_autoptr(GVariant) rows=g_variant_lookup_value(state,"OfflineDevices",G_VARIANT_TYPE("a(sss)"));
    if (!rows) return;
    u->offline_devices=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,NULL);
    GVariantIter it; const char *iface,*mac,*mode;
    g_variant_iter_init(&it,rows);
    while (g_variant_iter_next(&it,"(&s&s&s)",&iface,&mac,&mode))
        g_hash_table_add(u->offline_devices,g_strdup_printf("%s/%s",iface,mac));
}
static void state_ready(GObject *source,GAsyncResult *result,gpointer data) {
    Ui *u=data; GError *error=NULL;
    u->state_inflight=FALSE;
    GVariant *reply=g_dbus_proxy_call_finish(G_DBUS_PROXY(source),result,&error);
    if (!reply) {
        g_message("client_request=%" G_GUINT64_FORMAT " phase=state-reply result=failed error=%s",u->client_request,error->message);
        u->daemon_available=FALSE; u->shares_at=0; u->state_pending=FALSE;
        gtk_label_set_text(GTK_LABEL(u->uplink_label),"后台服务不可用 · 可继续查看客户端");
        read_offline_devices(u,NULL); settings_update(u,NULL); status(u,error->message); g_clear_error(&error); return;
    }
    u->daemon_available=TRUE; u->last_state_at=g_get_monotonic_time();
    GVariant *dict=g_variant_get_child_value(reply,0);
    g_variant_lookup(dict,"LastRequest","t",&u->last_server_request);
    g_clear_pointer(&u->shares_snapshot,g_variant_unref);
    u->shares_at=0;
    u->shares_snapshot=g_variant_lookup_value(dict,"Shares",G_VARIANT_TYPE("aa{sv}"));
    if (u->shares_snapshot) g_variant_lookup(dict,"SharesAt","x",&u->shares_at);
    else { /* Compatibility with older daemons: wireless falls back to local scan. */
        u->shares_snapshot=g_variant_lookup_value(dict,"WiredShares",G_VARIANT_TYPE("aa{sv}"));
        g_variant_lookup(dict,"WiredAt","x",&u->shares_at);
    }
    u->routes_at=0; g_variant_lookup(dict,"RoutesAt","x",&u->routes_at);
    g_clear_pointer(&u->exit4,g_variant_unref); g_clear_pointer(&u->exit6,g_variant_unref);
    u->exit4=g_variant_lookup_value(dict,"Exit4",G_VARIANT_TYPE_VARDICT);
    u->exit6=g_variant_lookup_value(dict,"Exit6",G_VARIANT_TYPE_VARDICT);
    g_hash_table_remove_all(u->routes);
    GVariant *routes=g_variant_lookup_value(dict,"Routes",G_VARIANT_TYPE("aa{sv}"));
    if (routes) {
        GVariantIter it; GVariant *entry; g_variant_iter_init(&it,routes);
        while ((entry=g_variant_iter_next_value(&it))) {
            const char *key=NULL;
            if (g_variant_lookup(entry,"Key","&s",&key)) g_hash_table_replace(u->routes,g_strdup(key),entry);
            else g_variant_unref(entry);
        }
        g_variant_unref(routes);
    }
    GVariant *enabled=g_variant_lookup_value(dict,"Enabled",G_VARIANT_TYPE("as"));
    g_hash_table_remove_all(u->enabled);
    if (enabled) {
        GVariantIter it; const char *key; g_variant_iter_init(&it,enabled);
        while (g_variant_iter_next(&it,"&s",&key)) g_hash_table_add(u->enabled,g_strdup(key));
        g_variant_unref(enabled);
    }
    g_hash_table_remove_all(u->vpn);
    GVariant *vpn=g_variant_lookup_value(dict,"Vpn",G_VARIANT_TYPE("as"));
    if (vpn) {
        GVariantIter it; const char *key; g_variant_iter_init(&it,vpn);
        while (g_variant_iter_next(&it,"&s",&key)) g_hash_table_add(u->vpn,g_strdup(key));
        g_variant_unref(vpn);
    }
    g_autoptr(GVariant) applied=g_variant_lookup_value(dict,"Applied",G_VARIANT_TYPE("a{ss}"));
    u->applied_known=applied!=NULL;
    g_hash_table_remove_all(u->applied);
    if (applied) {
        GVariantIter it; const char *key,*mode; g_variant_iter_init(&it,applied);
        while (g_variant_iter_next(&it,"{&s&s}",&key,&mode)) g_hash_table_insert(u->applied,g_strdup(key),g_strdup(mode));
    }
    const char *uplink="",*message="",*vpn_iface=""; gboolean vpn_up=FALSE,vpn_known=FALSE;
    g_variant_lookup(dict,"Uplink","&s",&uplink);
    g_variant_lookup(dict,"Busy","b",&u->daemon_busy); g_variant_lookup(dict,"Message","&s",&message);
    g_variant_lookup(dict,"VpnInterface","&s",&vpn_iface);
    g_variant_lookup(dict,"VpnAvailable","b",&vpn_up);
    g_variant_lookup(dict,"VpnKnown","b",&vpn_known);
    const char *ip4="",*ip6="",*detail4="等待探测",*detail6="等待探测";
    if (u->exit4) { g_variant_lookup(u->exit4,"IP","&s",&ip4); g_variant_lookup(u->exit4,"Detail","&s",&detail4); }
    if (u->exit6) { g_variant_lookup(u->exit6,"IP","&s",&ip6); g_variant_lookup(u->exit6,"Detail","&s",&detail6); }
    gint64 now=g_get_monotonic_time();
    g_autofree char *text=g_strdup_printf("物理出口：%s · VPN 接口：%s（%s）\nVPN 出口探测 IPv4：%s%s · IPv6：%s%s\n受管理设备的 IPv6 已阻断；出口探测不代表设备流量已通过 VPN",
        *uplink ? uplink : "不可用",vpn_iface,!vpn_known ? "状态未知":(vpn_up ? "接口及路由可用":"不可用"),
        status_exit_verified(u->exit4,now) ? "正常 · ":"未验证",status_exit_verified(u->exit4,now) ? ip4:"",
        status_exit_verified(u->exit6,now) ? "正常 · ":"未验证",status_exit_verified(u->exit6,now) ? ip6:"");
    gtk_label_set_text(GTK_LABEL(u->uplink_label),text);
    g_autofree char *exit_details=g_strdup_printf("IPv4：%s\nIPv6：%s",detail4,detail6);
    gtk_widget_set_tooltip_text(u->uplink_label,exit_details);
    if (g_strcmp0(u->daemon_message,message)) {
        g_free(u->daemon_message); u->daemon_message=g_strdup(message);
        if (*message) status(u,message);
    }
    if (u->client_request || u->last_server_request) {
        g_autoptr(GVariant) direct=g_variant_lookup_value(dict,"Enabled",G_VARIANT_TYPE("as"));
        g_autoptr(GVariant) vpn_state=g_variant_lookup_value(dict,"Vpn",G_VARIANT_TYPE("as"));
        g_autofree char *direct_text=direct ? g_variant_print(direct,FALSE):g_strdup("missing");
        g_autofree char *vpn_text=vpn_state ? g_variant_print(vpn_state,FALSE):g_strdup("missing");
        g_autofree char *summary=g_strdup_printf("%" G_GUINT64_FORMAT "|%s|%s|%s",u->last_server_request,direct_text,vpn_text,message);
        if (g_strcmp0(summary,u->last_state_log)) {
            g_message("request=%" G_GUINT64_FORMAT " client_request=%" G_GUINT64_FORMAT " phase=state-reply result=ok direct=%s vpn=%s busy=%d routes_age_ms=%" G_GINT64_FORMAT " message=%s",u->last_server_request,u->client_request,direct_text,vpn_text,u->daemon_busy,u->routes_at ? (g_get_monotonic_time()-u->routes_at)/1000:-1,message);
            g_free(u->last_state_log); u->last_state_log=g_steal_pointer(&summary);
        }
    }
    read_offline_devices(u,dict);
    settings_update(u,dict);
    g_variant_unref(dict); g_variant_unref(reply);
    if (u->state_pending) { u->state_pending=FALSE; get_state(u); }
}
static void get_state(Ui *u) {
    if (!u->proxy) return;
    if (u->state_inflight) { u->state_pending=TRUE; return; }
    u->state_inflight=TRUE;
    g_dbus_proxy_call(u->proxy,"GetState",NULL,G_DBUS_CALL_FLAGS_NONE,10000,NULL,state_ready,u);
}
static void toggle_done(GObject *source,GAsyncResult *result,gpointer data) {
    Ui *u=data; GError *error=NULL;
    GVariant *reply=g_dbus_proxy_call_finish(G_DBUS_PROXY(source),result,&error);
    u->changing=FALSE;
    if (!reply) {
        g_message("client_request=%" G_GUINT64_FORMAT " phase=switch-reply result=failed domain=%s code=%d error=%s",u->client_request,g_quark_to_string(error->domain),error->code,error->message);
        status(u,error->message); g_clear_error(&error);
    } else {
        g_message("client_request=%" G_GUINT64_FORMAT " phase=switch-reply result=ok awaiting=GetState-and-route-snapshot",u->client_request);
        g_variant_unref(reply); status(u,"规则已更新，正在等待设备真实流量验证。");
    }
    gtk_widget_set_sensitive(u->list,TRUE); get_state(u); refresh(u);
}
static void clicked(GtkButton *button,gpointer data) {
    Toggle *t=data; Ui *u=t->ui;
    if (!u->proxy || u->changing || u->daemon_busy || u->demo) return;
    u->client_request++;
    const char *caller=g_dbus_connection_get_unique_name(g_dbus_proxy_get_connection(u->proxy));
    g_message("client_request=%" G_GUINT64_FORMAT " phase=clicked caller=%s iface=%s mac=%s requested=%s button=%s",u->client_request,caller ?: "unknown",t->iface,t->mac,t->enable ? "direct":"vpn",gtk_button_get_label(button));
    u->changing=TRUE; gtk_widget_set_sensitive(u->list,FALSE);
    status(u,"正在验证权限并更新路由…");
    g_dbus_proxy_call(u->proxy,"SetBypass",g_variant_new("(ssb)",t->iface,t->mac,t->enable),G_DBUS_CALL_FLAGS_ALLOW_INTERACTIVE_AUTHORIZATION,180000,NULL,toggle_done,u);
}
static GtkWidget *button_for(Ui *u,const char *iface,const char *mac,gboolean direct,const char *text,gboolean external) {
    GtkWidget *button=gtk_button_new_with_label(text);
    gtk_widget_set_valign(button,GTK_ALIGN_CENTER);
    gtk_widget_set_sensitive(button,u->proxy && u->daemon_available && !u->daemon_busy && !u->changing && !u->demo && !external);
    if (external) gtk_widget_set_tooltip_text(button,"当前由 usb-vpn 管理；停用并清理其规则后才能使用 LinkHub 切换");
    Toggle *t=g_new0(Toggle,1); t->ui=u; t->iface=g_strdup(iface); t->mac=g_strdup(mac); t->enable=direct;
    g_object_set_data_full(G_OBJECT(button),"nmctl-focus-key",g_strdup_printf("device/%s/%s/%d",iface,mac,direct),g_free);
    g_signal_connect_data(button,"clicked",G_CALLBACK(clicked),t,toggle_free,0); return button;
}
typedef struct {
    GtkWidget *row,*name,*badge,*configured,*details,*actions,*buttons[2],*forget;
} DeviceView;
typedef struct {
    GtkWidget *row,*body,*button,*heading,*icon,*message;
    gboolean wired;
} GroupView;
static void set_label(GtkWidget *widget,const char *text) {
    if (g_strcmp0(gtk_label_get_text(GTK_LABEL(widget)),text)) gtk_label_set_text(GTK_LABEL(widget),text);
}
static void device_view_free(gpointer data) {
    DeviceView *v=data; GtkWidget *parent=gtk_widget_get_parent(v->row);
    if (parent) gtk_box_remove(GTK_BOX(parent),v->row);
    g_object_unref(v->row); g_free(v);
}
static void group_view_free(gpointer data) {
    GroupView *v=data; GtkWidget *parent=gtk_widget_get_parent(v->row);
    if (parent) gtk_list_box_remove(GTK_LIST_BOX(parent),v->row);
    g_object_unref(v->row); g_free(v);
}
static void forget_clicked(GtkButton *button,gpointer data);
static DeviceView *device_view(Ui *u,const char *key,const char *iface,const char *mac,GtkWidget *body) {
    DeviceView *v=g_hash_table_lookup(u->device_views,key);
    if (v) {
        if (gtk_widget_get_parent(v->row)!=body) {
            GtkWidget *parent=gtk_widget_get_parent(v->row);
            if (parent) gtk_box_remove(GTK_BOX(parent),v->row);
            gtk_box_append(GTK_BOX(body),v->row);
        }
        return v;
    }
    v=g_new0(DeviceView,1); v->row=gtk_box_new(GTK_ORIENTATION_HORIZONTAL,18); g_object_ref_sink(v->row);
    gtk_widget_add_css_class(v->row,"nmctl-device-row");
    GtkWidget *info=gtk_box_new(GTK_ORIENTATION_VERTICAL,5),*title=gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8);
    gtk_widget_set_margin_start(info,68);
    gtk_widget_set_hexpand(info,TRUE);
    v->name=label("","heading"); gtk_label_set_max_width_chars(GTK_LABEL(v->name),40);
    v->badge=route_badge("unknown"); v->configured=label("","dim-label");
    gtk_box_append(GTK_BOX(title),v->name); gtk_box_append(GTK_BOX(title),v->badge); gtk_box_append(GTK_BOX(title),v->configured);
    gtk_box_append(GTK_BOX(info),title);
    v->details=label("","dim-label");
    gtk_box_append(GTK_BOX(info),v->details);
    v->actions=gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8);
    gtk_widget_set_margin_end(v->actions,18);
    gtk_widget_set_valign(v->actions,GTK_ALIGN_CENTER);
    for (int direct=0;direct<2;direct++) {
        v->buttons[direct]=button_for(u,iface,mac,direct,direct ? "设为直连":"设为 VPN",FALSE);
        gtk_box_append(GTK_BOX(v->actions),v->buttons[direct]);
    }
    v->forget=gtk_button_new_with_label("忘记");
    g_object_set_data_full(G_OBJECT(v->forget),"setting",g_variant_ref_sink(g_variant_new("(ss)",iface,mac)),(GDestroyNotify)g_variant_unref);
    g_object_set_data_full(G_OBJECT(v->forget),"nmctl-focus-key",g_strdup_printf("device/%s/forget",key),g_free);
    g_signal_connect(v->forget,"clicked",G_CALLBACK(forget_clicked),u);
    gtk_box_append(GTK_BOX(v->actions),v->forget);
    gtk_box_append(GTK_BOX(v->row),info); gtk_box_append(GTK_BOX(v->row),v->actions);
    gtk_box_append(GTK_BOX(body),v->row); g_hash_table_insert(u->device_views,g_strdup(key),v); return v;
}
static void show_client(Ui *u,SharedNetwork *h,Client *c,GHashTable *seen,GtkWidget *body,gboolean offline) {
    g_autofree char *key=g_strdup_printf("%s/%s",h->iface,c->mac);
    g_hash_table_add(seen,g_strdup(key));
    gboolean enabled=g_hash_table_contains(u->enabled,key);
    const char *mode="unknown",*preview="unknown",*egress="",*detail="等待真实流量证据",*source="",*v4="unknown",*v6="unknown";
    gint64 observed_at=0,now_status=g_get_monotonic_time(); GVariant *route=NULL;
    gboolean external=FALSE;
    if (!offline && u->daemon_available && u->routes_at>0 && g_get_monotonic_time()-u->routes_at<10*G_USEC_PER_SEC) {
        route=g_hash_table_lookup(u->routes,key);
        if (route) {
            mode=status_observed_mode(route,now_status);
            g_variant_lookup(route,"Mode","&s",&preview); g_variant_lookup(route,"Egress","&s",&egress);
            g_variant_lookup(route,"ObservationDetail","&s",&detail); g_variant_lookup(route,"Source","&s",&source);
            if (strcmp(mode,"unknown")) {
                g_variant_lookup(route,"Observed4","&s",&v4); g_variant_lookup(route,"Observed6","&s",&v6);
                g_variant_lookup(route,"ObservedAt","x",&observed_at);
            }
            g_variant_lookup(route,"External","b",&external);
        }
    }
    const char *configured=enabled ? "direct":(g_hash_table_contains(u->vpn,key) ? "vpn":"unset");
    gboolean selected=strcmp(configured,"unset")!=0;
    gboolean pending=selected && u->daemon_available && u->applied_known &&
        g_strcmp0(g_hash_table_lookup(u->applied,key),configured)!=0;
    g_autoptr(GPtrArray) ipv4=client_ipv4_neighbors(c);
    gboolean inactive=offline || (c->wired && !c->neighbor_valid);
    gboolean usable=!inactive && ipv4->len>0;
    gboolean exit_verified=route && !strcmp(mode,"vpn") && status_device_exit_verified(route,u->exit4,u->exit6,now_status);
    const char *vpn_action=inactive ? NULL:route_action_label(mode,FALSE);
    const char *direct_action=inactive ? NULL:route_action_label(mode,TRUE);
    g_autofree char *row_state=g_strdup_printf("%" G_GUINT64_FORMAT "|%" G_GUINT64_FORMAT "|%s|%s|%s|%s|%d|%s|%s|%d|%d|%d",u->client_request,u->last_server_request,configured,mode,egress,detail,external,v4,v6,exit_verified,pending,usable);
    if (g_strcmp0(g_hash_table_lookup(u->logged_rows,key),row_state)) {
        g_message("request=%" G_GUINT64_FORMAT " client_request=%" G_GUINT64_FORMAT " phase=render device=%s configured=%s observed=%s ipv4=%s ipv6=%s preview=%s egress=%s source=%s external=%d routes_age_ms=%" G_GINT64_FORMAT " vpn_button=%s direct_button=%s pending=%d usable_ipv4=%d detail=%s",u->last_server_request,u->client_request,key,configured,mode,v4,v6,preview,egress,source,external,u->routes_at ? (g_get_monotonic_time()-u->routes_at)/1000:-1,vpn_action ?: "hidden",direct_action ?: "hidden",pending,usable,detail);
        g_hash_table_replace(u->logged_rows,g_strdup(key),g_steal_pointer(&row_state));
    }
    DeviceView *view=device_view(u,key,h->iface,c->mac,body);
    g_autofree char *display_name=device_display_name(c->name);
    set_label(view->name,display_name);
    const char *styles[]={"nmctl-route-direct","nmctl-route-vpn","nmctl-route-unknown","nmctl-route-warning"};
    const char *style=!strcmp(mode,"direct") ? styles[0]:(!strcmp(mode,"vpn") ? styles[1]:
        ((!strcmp(mode,"mixed") || !strcmp(mode,"pending") || !strcmp(mode,"other")) ? styles[3]:styles[2]));
    for (guint i=0;i<G_N_ELEMENTS(styles);i++) if (styles[i]!=style) gtk_widget_remove_css_class(view->badge,styles[i]);
    gtk_widget_add_css_class(view->badge,style);
    set_label(view->badge,exit_verified ? "VPN · 出口正常":status_mode_label(mode));
    const char *application_state=!selected ? "":(pending ? " · 待应用":
        (!u->demo && (!u->daemon_available || !u->applied_known) ? " · 应用状态未知":""));
    g_autofree char *configured_text=g_strdup_printf("LinkHub：%s%s",enabled ? "直连":(g_hash_table_contains(u->vpn,key) ? "VPN":"未指定"),application_state);
    set_label(view->configured,configured_text);
    g_autofree char *age=observed_at>0 ? g_strdup_printf(" · 证据 %" G_GINT64_FORMAT " 秒前",MAX((gint64)0,(now_status-observed_at)/G_USEC_PER_SEC)):g_strdup("");
    g_autofree char *route_text=g_strdup_printf("实际转发 IPv4：%s · IPv6：%s%s%s",status_mode_label(v4),status_mode_label(v6),age,external ? " · 已检测到 usb-vpn":"");
    g_autofree char *address_text=g_strdup_printf("%s%s",c->addresses ?: (offline ? c->mac:"IP 地址暂不可用"),
        offline ? " · 等待设备上线":(!usable ? " · 等待设备地址（IPv4）":""));
    set_label(view->details,address_text);
    g_autofree char *identity_text=g_strdup_printf("网卡厂商：%s  ·  设备类型：%s",c->vendor ?: (c->mac_local ? "未知（本地管理 MAC）":"未知"),device_kind_label(c->device_kind));
    g_autofree char *rx=c->has_rx ? g_format_size(c->rx) : g_strdup("—");
    g_autofree char *tx=c->has_tx ? g_format_size(c->tx) : g_strdup("—");
    gint64 now=c->sampled_at ?: g_get_monotonic_time(); Sample *previous=g_hash_table_lookup(u->samples,key);
    Sample *sample=g_new0(Sample,1);
    sample->rx=c->rx; sample->tx=c->tx; sample->time=now; sample->connected=c->connected; sample->generation=c->stats_generation;
    if (previous && previous->generation==c->stats_generation && c->has_rx && c->has_tx) {
        if (now==previous->time) { sample->up=previous->up; sample->down=previous->down; sample->has_rates=previous->has_rates; }
        else if (now>previous->time && c->connected>=previous->connected && c->rx>=previous->rx && c->tx>=previous->tx) {
            double seconds=(now-previous->time)/(double)G_USEC_PER_SEC;
            sample->up=(c->rx-previous->rx)/seconds; sample->down=(c->tx-previous->tx)/seconds; sample->has_rates=TRUE;
        }
    }
    g_autofree char *speed=g_strdup(c->has_rx && c->has_tx ? "正在采样…":"流量统计暂不可用");
    if (sample->has_rates) {
        g_autofree char *up=g_format_size((guint64)sample->up),*down=g_format_size((guint64)sample->down);
        g_free(speed); speed=g_strdup_printf("↑ %s/s    ↓ %s/s",up,down);
    }
    if (c->has_rx && c->has_tx) g_hash_table_replace(u->samples,g_strdup(key),sample);
    else { g_free(sample); g_hash_table_remove(u->samples,key); }
    g_autofree char *signal=c->has_signal ? g_strdup_printf("%d dBm",c->signal) : g_strdup("未知");
    g_autofree char *stats=g_strdup_printf("信号 %s  ·  已连接 %u:%02u:%02u\n上传 %s  ·  下载 %s  ·  %s\n链路速率：上传 %.1f / 下载 %.1f Mbit/s",signal,c->connected/3600,c->connected/60%60,c->connected%60,rx,tx,speed,c->rx_mbps,c->tx_mbps);
    if (h->wired) {
        g_free(stats); stats=g_strdup_printf("%s\n转发上传 %s  ·  转发下载 %s  ·  %s",client_state_label(c),rx,tx,speed);
    }
    g_autofree char *tooltip=g_strdup_printf("%s\n\nMAC：%s\n接口：%s\n%s\n\n%s",
        offline ? "设备离线或暂时无法查询；所选模式已保留":route_text,
        c->mac,h->iface,identity_text,
        offline ? "等待设备重新上线":stats);
    gtk_widget_set_tooltip_text(view->row,tooltip);
    gtk_widget_set_visible(view->forget,inactive && selected);
    gtk_widget_set_sensitive(view->forget,u->proxy && u->daemon_available && !u->daemon_busy && !u->changing &&
                             !u->demo && u->offline_devices && g_hash_table_contains(u->offline_devices,key));
    for (int direct=0;direct<2;direct++) {
        const char *action=direct ? direct_action:vpn_action;
        GtkWidget *button=view->buttons[direct];
        if (action && g_strcmp0(gtk_button_get_label(GTK_BUTTON(button)),action)) gtk_button_set_label(GTK_BUTTON(button),action);
        gtk_widget_set_visible(button,action!=NULL);
        gtk_widget_set_sensitive(button,usable && u->proxy && u->daemon_available && !u->daemon_busy && !u->changing && !u->demo && !external);
        const char *disabled_reason=u->demo ? "演示模式不支持切换":
            (!u->proxy || !u->daemon_available) ? "后台服务不可用，暂时无法切换；请检查 nmctl-daemon 服务状态":
            (u->changing || u->daemon_busy) ? "正在处理网络切换，请稍候":
            external ? "当前由 usb-vpn 管理":
            !usable ? "等待设备上线并取得有效 IPv4 邻居地址后可切换；租约地址不能单独用于切换":NULL;
        gtk_widget_set_tooltip_text(button,disabled_reason);
    }
}
static void share_toggle_free(gpointer data,GClosure *closure) {
    (void)closure; ShareToggle *t=data; g_free(t->key); g_free(t);
}
static void share_toggled(GtkToggleButton *button,gpointer data) {
    ShareToggle *t=data; gboolean expanded=gtk_toggle_button_get_active(button);
    if (expanded) g_hash_table_remove(t->ui->collapsed_shares,t->key);
    else g_hash_table_add(t->ui->collapsed_shares,g_strdup(t->key));
    gtk_widget_set_visible(t->body,expanded);
    gtk_label_set_text(GTK_LABEL(t->arrow),expanded ? "▼":"▶");
    gtk_widget_set_tooltip_text(GTK_WIDGET(button),expanded ? "收起设备列表":"展开设备列表");
    gtk_accessible_update_state(GTK_ACCESSIBLE(button),GTK_ACCESSIBLE_STATE_EXPANDED,expanded,-1);
}
static GroupView *group_view(Ui *u,SharedNetwork *h) {
    GroupView *v=g_hash_table_lookup(u->group_views,h->iface);
    if (v) return v;
    v=g_new0(GroupView,1); v->wired=h->wired;
    GtkWidget *group=gtk_box_new(GTK_ORIENTATION_VERTICAL,0),*header=gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8);
    v->row=gtk_list_box_row_new(); g_object_ref_sink(v->row);
    gtk_list_box_row_set_activatable(GTK_LIST_BOX_ROW(v->row),FALSE);
    gtk_list_box_row_set_selectable(GTK_LIST_BOX_ROW(v->row),FALSE);
    gtk_widget_set_focusable(v->row,FALSE);
    gtk_list_box_row_set_child(GTK_LIST_BOX_ROW(v->row),group);
    v->body=gtk_box_new(GTK_ORIENTATION_VERTICAL,0); v->button=gtk_toggle_button_new();
    gtk_widget_add_css_class(v->button,"flat"); gtk_widget_add_css_class(v->button,"nmctl-share-toggle");
    ShareToggle *toggle=g_new0(ShareToggle,1); toggle->ui=u; toggle->body=v->body;
    toggle->key=g_strdup_printf("%s/%s",h->wired ? "wired":"wifi",h->iface);
    g_object_set_data_full(G_OBJECT(v->button),"nmctl-focus-key",g_strconcat("share/",toggle->key,NULL),g_free);
    toggle->arrow=gtk_label_new("▼"); gtk_widget_set_size_request(toggle->arrow,14,-1);
    v->icon=gtk_image_new_from_icon_name(h->wired ? "network-wired-symbolic":"network-wireless-symbolic");
    gtk_image_set_pixel_size(GTK_IMAGE(v->icon),20); gtk_widget_set_valign(v->icon,GTK_ALIGN_CENTER);
    v->heading=label("","heading"); gtk_widget_set_hexpand(v->heading,TRUE);
    gtk_box_append(GTK_BOX(header),toggle->arrow); gtk_box_append(GTK_BOX(header),v->icon); gtk_box_append(GTK_BOX(header),v->heading);
    gtk_button_set_child(GTK_BUTTON(v->button),header);
    gtk_widget_set_margin_top(v->button,12); gtk_widget_set_margin_bottom(v->button,8);
    gtk_widget_set_margin_start(v->button,9); gtk_widget_set_margin_end(v->button,18);
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(v->button),!g_hash_table_contains(u->collapsed_shares,toggle->key));
    share_toggled(GTK_TOGGLE_BUTTON(v->button),toggle);
    g_signal_connect_data(v->button,"toggled",G_CALLBACK(share_toggled),toggle,share_toggle_free,0);
    v->message=label("","dim-label"); gtk_widget_set_margin_start(v->message,68); gtk_widget_set_margin_end(v->message,18);
    gtk_box_append(GTK_BOX(v->body),v->message);
    gtk_box_append(GTK_BOX(group),v->button); gtk_box_append(GTK_BOX(group),v->body);
    gtk_list_box_append(GTK_LIST_BOX(u->list),v->row);
    g_hash_table_insert(u->group_views,g_strdup(h->iface),v); return v;
}
static void render(Ui *u,GPtrArray *hotspots) {
    if (u->changing) return;
    GtkWidget *viewport=gtk_scrolled_window_get_child(GTK_SCROLLED_WINDOW(u->scroll));
    if (!u->restore_handler) {
        u->scroll_value=gtk_adjustment_get_value(gtk_scrolled_window_get_vadjustment(GTK_SCROLLED_WINDOW(u->scroll)));
        u->scroll_to_focus=GTK_IS_VIEWPORT(viewport) && gtk_viewport_get_scroll_to_focus(GTK_VIEWPORT(viewport));
    }
    /* Removing the focused row must not scroll to a replacement first row. */
    if (GTK_IS_VIEWPORT(viewport)) gtk_viewport_set_scroll_to_focus(GTK_VIEWPORT(viewport),FALSE);
    GtkWidget *focused=gtk_window_get_focus(GTK_WINDOW(u->window));
    gboolean had_focus=focused && gtk_widget_is_ancestor(focused,u->list);
    g_autofree char *focus_key=had_focus ? g_strdup(g_object_get_data(G_OBJECT(focused),"nmctl-focus-key")):NULL;
    guint count=0,wired_recent=0,wired_unknown=0; gboolean failed=FALSE;
    g_autoptr(GHashTable) seen=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,NULL);
    g_autoptr(GHashTable) groups=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,NULL);
    for (guint i=0;i<hotspots->len;i++) {
        SharedNetwork *h=hotspots->pdata[i]; GroupView *v=group_view(u,h);
        g_hash_table_add(groups,g_strdup(h->iface));
        g_autofree char *title=g_strdup_printf("%s · %s  ·  %s",h->wired ? "有线共享":"Wi-Fi 热点",h->name ?: "",h->iface);
        set_label(v->heading,title); gtk_accessible_update_property(GTK_ACCESSIBLE(v->button),GTK_ACCESSIBLE_PROPERTY_LABEL,title,-1);
        gboolean empty=!h->clients || !h->clients->len;
        set_label(v->message,h->error ?: (h->wired ? "尚未发现设备；请让设备访问共享网络。":"暂无已关联设备。"));
        gtk_widget_set_visible(v->message,h->error || empty);
        if (h->error) { gtk_widget_add_css_class(v->message,"error"); failed=TRUE; }
        else gtk_widget_remove_css_class(v->message,"error");
        for (guint j=0;h->clients && j<h->clients->len;j++) {
            Client *c=h->clients->pdata[j]; show_client(u,h,c,seen,v->body,FALSE);
            if (!h->wired) count++; else if (c->state==CLIENT_REACHABLE) wired_recent++; else wired_unknown++;
        }
    }
    GHashTableIter it; gpointer key,value;
    for (int mode=0;mode<2;mode++) {
        g_hash_table_iter_init(&it,mode ? u->vpn:u->enabled);
        while (g_hash_table_iter_next(&it,&key,NULL)) {
            if (g_hash_table_contains(seen,key)) continue;
            g_auto(GStrv) pair=g_strsplit(key,"/",2); if (!pair[1]) continue;
            GroupView *v=g_hash_table_lookup(u->group_views,pair[0]);
            SharedNetwork h={.iface=pair[0],.name="共享接口暂不可用",.wired=v ? v->wired:FALSE};
            if (!v) v=group_view(u,&h);
            if (!g_hash_table_contains(groups,pair[0])) {
                g_autofree char *title=g_strdup_printf("共享接口暂不可用 · %s",pair[0]); set_label(v->heading,title);
                gtk_widget_set_visible(v->message,FALSE);
            }
            g_hash_table_add(groups,g_strdup(pair[0]));
            DeviceView *previous=g_hash_table_lookup(u->device_views,key);
            Client c={.iface=pair[0],.mac=pair[1],.wired=h.wired,.name=previous ? (char*)gtk_label_get_text(GTK_LABEL(previous->name)):NULL};
            show_client(u,&h,&c,seen,v->body,TRUE);
        }
    }
    g_hash_table_iter_init(&it,u->device_views);
    while (g_hash_table_iter_next(&it,&key,&value)) if (!g_hash_table_contains(seen,key)) g_hash_table_iter_remove(&it);
    g_hash_table_iter_init(&it,u->group_views);
    while (g_hash_table_iter_next(&it,&key,&value)) if (!g_hash_table_contains(groups,key)) g_hash_table_iter_remove(&it);
    GHashTable *caches[]={u->samples,u->logged_rows};
    for (guint i=0;i<G_N_ELEMENTS(caches);i++) {
        g_hash_table_iter_init(&it,caches[i]);
        while (g_hash_table_iter_next(&it,&key,NULL)) if (!g_hash_table_contains(seen,key)) g_hash_table_iter_remove(&it);
    }
    g_autofree char *summary=hotspots->len ? g_strdup_printf("Wi-Fi 在线 %u  ·  有线近期响应 %u  ·  待确认 %u%s",count,wired_recent,wired_unknown,failed ? " · 部分信息不可用":""):g_strdup("尚未开启网络共享");
    set_label(u->summary,summary);
    if (had_focus && !gtk_window_get_focus(GTK_WINDOW(u->window))) {
        GtkWidget *replacement=focus_key ? find_focus_key(u->list,focus_key):NULL;
        if (replacement && gtk_widget_is_sensitive(replacement) && gtk_widget_is_visible(replacement)) gtk_widget_grab_focus(replacement);
        else gtk_window_set_focus(GTK_WINDOW(u->window),NULL);
    }
    GdkFrameClock *clock=gtk_widget_get_frame_clock(u->scroll);
    if (clock && !u->restore_handler) {
        u->restore_clock=g_object_ref(clock);
        u->restore_handler=g_signal_connect_after(clock,"layout",G_CALLBACK(restore_scroll),u);
        gdk_frame_clock_request_phase(clock,GDK_FRAME_CLOCK_PHASE_LAYOUT);
    } else if (!clock && GTK_IS_VIEWPORT(viewport)) {
        gtk_viewport_set_scroll_to_focus(GTK_VIEWPORT(viewport),u->scroll_to_focus);
    }
}
static void scan_worker(GTask *task,gpointer source,gpointer data,GCancellable *cancel) {
    (void)source; (void)cancel; GPtrArray *hotspots=data;
    GPtrArray *unnamed=g_ptr_array_new();
    for (guint i=0;i<hotspots->len;i++) {
        SharedNetwork *h=hotspots->pdata[i]; GError *error=NULL;
        if (h->clients) continue; /* A fresh daemon snapshot includes privileged lease names and counters. */
        h->clients=h->wired ? wired_read(h->iface,&error):stations_read(h->iface,&error);
        if (!h->clients) { h->error=g_strdup(error->message); g_error_free(error); continue; }
        if (!h->wired) { clients_add_neighbors(h->iface,h->clients); clients_add_names(h->clients); }
        for (guint j=0;j<h->clients->len;j++) g_ptr_array_add(unnamed,h->clients->pdata[j]);
    }
    clients_add_mdns(unnamed); clients_add_identity(unnamed); g_ptr_array_unref(unnamed);
    g_task_return_boolean(task,TRUE);
}
static void scan_done(GObject *source,GAsyncResult *result,gpointer data) {
    (void)source; Ui *u=data; u->scanning=FALSE;
    render(u,g_task_get_task_data(G_TASK(result)));
}
static GPtrArray *demo_hotspots(void) {
    GPtrArray *hotspots=g_ptr_array_new_with_free_func((GDestroyNotify)share_free);
    SharedNetwork *h=g_new0(SharedNetwork,1); h->iface=g_strdup("wlp3s0"); h->name=g_strdup("我的热点 · 演示数据");
    h->clients=g_ptr_array_new_with_free_func((GDestroyNotify)client_free);
    const char *macs[]={"68:3e:26:9d:c5:b5","e8:84:a5:ff:c2:8d","a2:d3:a9:8d:ef:ef"};
    for (int i=0;i<3;i++) {
        Client *c=g_new0(Client,1); c->iface=g_strdup(h->iface); c->mac=g_strdup(macs[i]);
        const char *names[]={"Alice-iPhone","DESKTOP-AB12CD3","android-123456"};
        c->name=g_strdup(names[i]); c->name_source=i==0 ? NAME_MDNS:NAME_DHCP;
        c->addresses=g_strdup_printf("10.42.0.%d",20+i); c->signal=i ? -30:-56; c->has_signal=TRUE;
        c->neighbor_addresses=g_strdup(c->addresses); c->neighbor_valid=TRUE;
        c->rx=34850872/(i+1); c->tx=449960753/(i+1); c->has_rx=c->has_tx=TRUE;
        c->connected=21241/(i+1); c->rx_mbps=103.2; c->tx_mbps=121.8; g_ptr_array_add(h->clients,c);
    }
    g_ptr_array_add(hotspots,h);
    SharedNetwork *wired=g_new0(SharedNetwork,1); wired->wired=TRUE; wired->iface=g_strdup("enx00e04c0b4440");
    wired->name=g_strdup("USB 网卡共享 · 演示数据"); wired->clients=g_ptr_array_new_with_free_func((GDestroyNotify)client_free);
    for (guint i=0;i<2;i++) {
        Client *c=g_new0(Client,1); c->wired=TRUE; c->iface=g_strdup(wired->iface);
        c->mac=g_strdup(i ? "02:11:22:33:44:66":"02:11:22:33:44:55");
        c->addresses=g_strdup(i ? "10.43.0.21":"10.43.0.20"); c->name=g_strdup(i ? "待确认的电脑":"有线电脑");
        c->state=i ? CLIENT_UNCONFIRMED:CLIENT_REACHABLE; c->neighbor_valid=!i; c->lease_valid=TRUE;
        if (!i) c->neighbor_addresses=g_strdup(c->addresses);
        c->has_rx=c->has_tx=TRUE; c->rx=18312555; c->tx=116951693; g_ptr_array_add(wired->clients,c);
    }
    g_ptr_array_add(hotspots,wired);
    for (guint i=0;i<hotspots->len;i++) clients_add_identity(((SharedNetwork*)hotspots->pdata[i])->clients);
    return hotspots;
}
static void demo_route_states(Ui *u,GPtrArray *shares) {
    const char *modes[]={"direct","vpn","unknown","mixed","pending"}; guint index=0;
    g_hash_table_remove_all(u->routes); g_hash_table_remove_all(u->enabled); g_hash_table_remove_all(u->vpn);
    for (guint i=0;i<shares->len;i++) {
        SharedNetwork *share=shares->pdata[i];
        for (guint j=0;j<share->clients->len;j++) {
            Client *c=share->clients->pdata[j]; const char *mode=modes[index++ % G_N_ELEMENTS(modes)];
            g_autofree char *key=g_strdup_printf("%s/%s",c->iface,c->mac);
            GVariantBuilder b; g_variant_builder_init(&b,G_VARIANT_TYPE_VARDICT);
            g_variant_builder_add(&b,"{sv}","Mode",g_variant_new_string(mode));
            g_variant_builder_add(&b,"{sv}","ObservedMode",g_variant_new_string(mode));
            g_variant_builder_add(&b,"{sv}","Observed4",g_variant_new_string(mode));
            g_variant_builder_add(&b,"{sv}","Observed6",g_variant_new_string("unknown"));
            g_variant_builder_add(&b,"{sv}","ObservedAt",g_variant_new_int64(g_get_monotonic_time()));
            g_variant_builder_add(&b,"{sv}","ObservationSampledAt",g_variant_new_int64(g_get_monotonic_time()));
            g_variant_builder_add(&b,"{sv}","ObservationValidUntil",g_variant_new_int64(g_get_monotonic_time()+30*G_USEC_PER_SEC));
            g_variant_builder_add(&b,"{sv}","ObservationDetail",g_variant_new_string("演示状态，非真实网络信息"));
            g_variant_builder_add(&b,"{sv}","Egress",g_variant_new_string(!strcmp(mode,"direct") ? "enp2s0f0":(!strcmp(mode,"vpn") ? "wg0-mullvad":"")));
            g_variant_builder_add(&b,"{sv}","Source",g_variant_new_string(c->addresses ?: ""));
            g_variant_builder_add(&b,"{sv}","Detail",g_variant_new_string("演示路由状态，非真实网络信息"));
            g_hash_table_insert(u->routes,g_strdup(key),g_variant_ref_sink(g_variant_builder_end(&b)));
            if (!strcmp(mode,"direct")) g_hash_table_add(u->enabled,g_strdup(key));
            if (!strcmp(mode,"vpn") || (c->wired && !c->neighbor_valid)) g_hash_table_add(u->vpn,g_strdup(key));
        }
    }
    u->daemon_available=TRUE; u->routes_at=g_get_monotonic_time();
}
static gboolean refresh(gpointer data) {
    Ui *u=data;
    if (u->scanning || u->changing) return G_SOURCE_CONTINUE;
    if (u->demo) { GPtrArray *h=demo_hotspots(); demo_route_states(u,h); render(u,h); g_ptr_array_unref(h); return G_SOURCE_CONTINUE; }
    if (!u->state_inflight && g_get_monotonic_time()-u->last_state_at>5*G_USEC_PER_SEC) get_state(u);
    if (!u->nm) return G_SOURCE_CONTINUE;
    u->scanning=TRUE;
    GTask *task=g_task_new(NULL,NULL,scan_done,u);
    GPtrArray *shares=network_shares(u->nm); shares_apply_snapshot(shares,u->shares_snapshot,u->shares_at,g_get_monotonic_time());
    g_task_set_task_data(task,shares,(GDestroyNotify)g_ptr_array_unref);
    g_task_run_in_thread(task,scan_worker); g_object_unref(task); return G_SOURCE_CONTINUE;
}
static void daemon_signal(GDBusProxy *proxy,const char *sender,const char *name,GVariant *params,gpointer data) {
    (void)proxy; (void)sender; (void)name; (void)params; get_state(data);
}
static void proxy_ready(GObject *source,GAsyncResult *result,gpointer data) {
    (void)source; Ui *u=data; GError *error=NULL;
    u->proxy=g_dbus_proxy_new_for_bus_finish(result,&error);
    if (!u->proxy) { status(u,error->message); g_clear_error(&error); return; }
    g_signal_connect(u->proxy,"g-signal",G_CALLBACK(daemon_signal),u); get_state(u);
}
static void nm_ready(GObject *source,GAsyncResult *result,gpointer data) {
    (void)source; Ui *u=data; GError *error=NULL;
    u->nm=nm_client_new_finish(result,&error);
    if (!u->nm) { status(u,error->message); g_clear_error(&error); return; }
    if (!nm_client_get_nm_running(u->nm)) status(u,"NetworkManager 当前未运行");
    refresh(u);
}
static void settings_render(Ui *u);
static void settings_done(GObject *source,GAsyncResult *result,gpointer data) {
    Ui *u=data;
    g_autoptr(GError) error=NULL;
    g_autoptr(GVariant) reply=g_dbus_proxy_call_finish(G_DBUS_PROXY(source),result,&error);
    u->changing=FALSE;
    if (error) g_dbus_error_strip_remote_error(error);
    const char *message=reply ? "设置已更新" : error->message;
    gtk_label_set_text(GTK_LABEL(u->settings_message),message);
    gtk_widget_set_visible(u->settings_message,reply==NULL);
    status(u,message);
    /* Restore the authoritative switch positions even if a request failed. */
    settings_render(u);
    get_state(u);
}
static void settings_call(Ui *u,const char *method,GVariant *args) {
    g_autoptr(GVariant) params=g_variant_ref_sink(args);
    if (!u->proxy || !u->daemon_available || u->daemon_busy || u->changing || u->demo) return;
    u->changing=TRUE;
    gtk_widget_set_sensitive(u->settings_list,FALSE);
    gtk_label_set_text(GTK_LABEL(u->settings_message),"正在更新…");
    gtk_widget_set_visible(u->settings_message,TRUE);
    g_dbus_proxy_call(u->proxy,method,params,G_DBUS_CALL_FLAGS_ALLOW_INTERACTIVE_AUTHORIZATION,180000,NULL,settings_done,u);
}
static gboolean service_toggled(GtkSwitch *button,gboolean enabled,gpointer data) {
    const char *profile,*name;
    g_variant_get(g_object_get_data(G_OBJECT(button),"setting"),"(&s&s)",&profile,&name);
    settings_call(data,"SetServiceEnabled",g_variant_new("(ssb)",profile,name,enabled));
    return TRUE;
}
static void forget_done(GObject *source,GAsyncResult *result,gpointer data) {
    Ui *u=data;
    g_autoptr(GError) error=NULL;
    g_autoptr(GVariant) reply=g_dbus_proxy_call_finish(G_DBUS_PROXY(source),result,&error);
    u->changing=FALSE;
    gtk_widget_set_sensitive(u->list,TRUE);
    if (error) g_dbus_error_strip_remote_error(error);
    status(u,reply ? "已忘记设备，下次连接将使用系统默认策略" : error->message);
    get_state(u);
}
static void forget_confirmed(GObject *source,GAsyncResult *result,gpointer data) {
    Ui *u=data;
    if (gtk_alert_dialog_choose_finish(GTK_ALERT_DIALOG(source),result,NULL)!=1) return;
    GVariant *device=g_object_get_data(source,"setting");
    const char *iface,*mac; g_variant_get(device,"(&s&s)",&iface,&mac);
    g_autofree char *key=g_strdup_printf("%s/%s",iface,mac);
    if (!u->offline_devices || !g_hash_table_contains(u->offline_devices,key)) {
        status(u,"设备离线状态已变化，请查看最新列表"); return;
    }
    if (!u->proxy || !u->daemon_available || u->daemon_busy || u->changing || u->demo) {
        status(u,"暂时无法忘记设备，请稍后重试"); return;
    }
    u->changing=TRUE;
    gtk_widget_set_sensitive(u->list,FALSE);
    status(u,"正在忘记离线设备…");
    g_dbus_proxy_call(u->proxy,"ForgetOfflineDevice",device,G_DBUS_CALL_FLAGS_ALLOW_INTERACTIVE_AUTHORIZATION,
                      180000,NULL,forget_done,u);
}
static void forget_clicked(GtkButton *button,gpointer data) {
    Ui *u=data;
    GVariant *device=g_object_get_data(G_OBJECT(button),"setting");
    const char *iface,*mac;
    g_variant_get(device,"(&s&s)",&iface,&mac);
    g_autoptr(GtkAlertDialog) dialog=gtk_alert_dialog_new("忘记 %s 上的 %s？",iface,mac);
    const char *buttons[]={"取消","忘记设备",NULL};
    gtk_alert_dialog_set_detail(dialog,"将移除此设备保存的网络模式。下次连接时使用系统默认策略。");
    gtk_alert_dialog_set_buttons(dialog,buttons);
    gtk_alert_dialog_set_cancel_button(dialog,0);
    gtk_alert_dialog_set_default_button(dialog,0);
    g_object_set_data_full(G_OBJECT(dialog),"setting",g_variant_ref(device),(GDestroyNotify)g_variant_unref);
    gtk_alert_dialog_choose(dialog,GTK_WINDOW(u->window),NULL,forget_confirmed,u);
}
static void settings_row(GtkWidget *box,const char *text,GtkWidget *control,GVariant *setting) {
    GtkWidget *row=gtk_box_new(GTK_ORIENTATION_HORIZONTAL,12);
    GtkWidget *title=label(text,NULL);
    gtk_widget_set_hexpand(title,TRUE);
    gtk_box_append(GTK_BOX(row),title);
    gtk_widget_set_valign(control,GTK_ALIGN_CENTER);
    g_object_set_data_full(G_OBJECT(control),"setting",g_variant_ref_sink(setting),(GDestroyNotify)g_variant_unref);
    gtk_box_append(GTK_BOX(row),control);
    gtk_box_append(GTK_BOX(box),row);
}
static guint uplink_options(GVariant *settings,GtkStringList *labels,GPtrArray *ids) {
    const char *preferred,*automatic,*iface,*kind;
    g_autoptr(GVariant) choices=NULL;
    g_variant_get(settings,"(&s&s@a(ss))",&preferred,&automatic,&choices);
    g_autofree char *auto_label=*automatic ? g_strdup_printf("自动选择（当前：%s）",automatic):g_strdup("自动选择（暂无可用出口）");
    gtk_string_list_append(labels,auto_label);
    g_ptr_array_add(ids,g_strdup(""));
    guint selected=0;
    GVariantIter it;
    g_variant_iter_init(&it,choices);
    while (g_variant_iter_next(&it,"(&s&s)",&iface,&kind)) {
        g_autofree char *title=g_strdup_printf("%s · %s",g_str_equal(kind,"wifi") ? "Wi-Fi":"有线",iface);
        if (g_str_equal(preferred,iface)) selected=ids->len;
        gtk_string_list_append(labels,title);
        g_ptr_array_add(ids,g_strdup(iface));
    }
    if (*preferred && !selected) {
        g_autofree char *title=g_strdup_printf("%s（接口不可用）",preferred);
        selected=ids->len;
        gtk_string_list_append(labels,title);
        g_ptr_array_add(ids,g_strdup(preferred));
    }
    return selected;
}
static guint vpn_options(GVariant *settings,GtkStringList *labels,GPtrArray *ids) {
    const char *configured,*iface;
    gboolean known;
    g_autoptr(GVariant) choices=NULL;
    g_variant_get(settings,"(&sb@as)",&configured,&known,&choices);
    guint selected=GTK_INVALID_LIST_POSITION;
    GVariantIter it;
    g_variant_iter_init(&it,choices);
    while (g_variant_iter_next(&it,"&s",&iface)) {
        if (g_str_equal(configured,iface)) selected=ids->len;
        gtk_string_list_append(labels,iface);
        g_ptr_array_add(ids,g_strdup(iface));
    }
    if (selected==GTK_INVALID_LIST_POSITION) {
        g_autofree char *title=g_strdup_printf("%s（%s）",configured,known ? "接口不可用":"状态未知");
        selected=ids->len;
        gtk_string_list_append(labels,title);
        g_ptr_array_add(ids,g_strdup(configured));
    }
    return selected;
}
static void interface_selected(GtkDropDown *picker,GParamSpec *spec,gpointer data) {
    (void)spec;
    GPtrArray *ids=g_object_get_data(G_OBJECT(picker),"interfaces");
    guint index=gtk_drop_down_get_selected(picker);
    if (index<ids->len)
        settings_call(data,g_object_get_data(G_OBJECT(picker),"method"),g_variant_new("(s)",(char *)ids->pdata[index]));
}
static void append_interface_picker(Ui *u,gboolean vpn) {
    const char *name=vpn ? "VPN 接口":"物理出口";
    GVariant *settings=vpn ? u->vpn_settings:u->uplink_settings;
    GtkWidget *row=gtk_box_new(GTK_ORIENTATION_HORIZONTAL,12);
    gtk_box_append(GTK_BOX(u->settings_list),row);
    GtkWidget *caption=gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8);
    gtk_box_append(GTK_BOX(row),caption);
    GtkWidget *icon=gtk_image_new_from_icon_name(vpn ? "network-vpn-symbolic":"network-transmit-receive-symbolic");
    gtk_image_set_pixel_size(GTK_IMAGE(icon),16);
    gtk_widget_set_valign(icon,GTK_ALIGN_CENTER);
    gtk_accessible_update_state(GTK_ACCESSIBLE(icon),GTK_ACCESSIBLE_STATE_HIDDEN,TRUE,-1);
    gtk_box_append(GTK_BOX(caption),icon);
    GtkWidget *title=label(name,"heading");
    gtk_label_set_wrap(GTK_LABEL(title),FALSE);
    gtk_box_append(GTK_BOX(caption),title);
    if (!settings) {
        gtk_box_append(GTK_BOX(row),label(u->daemon_available ? "请更新后台以选择接口":"等待后台服务","dim-label"));
        return;
    }
    GtkStringList *labels=gtk_string_list_new(NULL);
    GPtrArray *ids=g_ptr_array_new_with_free_func(g_free);
    guint selected=vpn ? vpn_options(settings,labels,ids):uplink_options(settings,labels,ids);
    GtkWidget *picker=gtk_drop_down_new(G_LIST_MODEL(labels),NULL);
    g_object_set_data(G_OBJECT(picker),"method",vpn ? "SetVpnInterface":"SetUplink");
    g_object_set_data_full(G_OBJECT(picker),"interfaces",ids,(GDestroyNotify)g_ptr_array_unref);
    gtk_drop_down_set_selected(GTK_DROP_DOWN(picker),selected);
    gtk_accessible_update_property(GTK_ACCESSIBLE(picker),GTK_ACCESSIBLE_PROPERTY_LABEL,name,-1);
    gtk_widget_set_hexpand(picker,TRUE);
    gtk_widget_set_margin_end(picker,8);
    gtk_box_append(GTK_BOX(row),picker);
    g_signal_connect(picker,"notify::selected",G_CALLBACK(interface_selected),u);
}
static void settings_render(Ui *u) {
    GtkWidget *box=u->settings_list;
    if (!box) return;
    u->settings_available=u->daemon_available;
    GtkWidget *child;
    while ((child=gtk_widget_get_first_child(box))) gtk_box_remove(GTK_BOX(box),child);
    gtk_widget_set_sensitive(box,u->daemon_available && !u->changing && !u->daemon_busy && !u->demo);
    append_interface_picker(u,FALSE);
    append_interface_picker(u,TRUE);
    gtk_box_append(GTK_BOX(box),label("直连模式下通过 VPN 的服务","heading"));
    if (!u->services) {
        const char *message=u->daemon_available ? "后台未提供分流服务清单" : "等待后台服务";
        gtk_box_append(GTK_BOX(box),label(message,"dim-label"));
    } else {
        GVariantIter it;
        const char *profile,*service,*last=NULL;
        gboolean enabled;
        guint active,known,total;
        g_variant_iter_init(&it,u->services);
        while (g_variant_iter_next(&it,"(&s&sbuuu)",&profile,&service,&enabled,&active,&known,&total)) {
            if (g_strcmp0(last,profile)) {
                const char *group=g_str_equal(profile,"usb") ? "USB 有线共享":"Wi-Fi 热点及其他有线共享";
                gtk_box_append(GTK_BOX(box),label(group,"heading"));
                if (!total) gtk_box_append(GTK_BOX(box),label(u->demo ? "演示设置" : "暂无已接管的直连设备","dim-label"));
                last=profile;
            }
            GtkWidget *button=gtk_switch_new();
            gtk_widget_set_margin_end(button,8);
            gtk_switch_set_active(GTK_SWITCH(button),enabled);
            g_autoptr(GString) text=g_string_new(service);
            if (total) g_string_append_printf(text," · %u/%u 台确认启用",active,total);
            guint pending=enabled ? known-active:active;
            if (pending) g_string_append_printf(text," · %u 台待更新",pending);
            if (known<total) g_string_append_printf(text," · %u 台待确认",total-known);
            settings_row(box,text->str,button,g_variant_new("(ss)",profile,service));
            gtk_accessible_update_property(GTK_ACCESSIBLE(button),GTK_ACCESSIBLE_PROPERTY_LABEL,text->str,-1);
            g_signal_connect(button,"state-set",G_CALLBACK(service_toggled),u);
        }
    }
    /* Measure the scroller independently of the width requested on its parent. */
    GtkWidget *scroll=gtk_widget_get_first_child(u->settings_box);
    int natural_width;
    gtk_widget_measure(scroll,GTK_ORIENTATION_HORIZONTAL,-1,NULL,&natural_width,NULL,NULL);
    int base_width=MAX(310,natural_width);
    gtk_widget_set_size_request(u->settings_box,base_width+(base_width*16+99)/100,-1);
}
static gboolean replace_settings_value(GVariant **current,GVariant *value) {
    if (*current==value || (*current && value && g_variant_equal(*current,value))) {
        if (value) g_variant_unref(value);
        return FALSE;
    }
    g_clear_pointer(current,g_variant_unref);
    *current=value;
    return TRUE;
}
static void settings_update(Ui *u,GVariant *state) {
    gboolean changed=replace_settings_value(&u->services,state ? g_variant_lookup_value(state,"ServiceSettings",G_VARIANT_TYPE("a(ssbuuu)")):NULL);
    changed |= replace_settings_value(&u->uplink_settings,state ? g_variant_lookup_value(state,"UplinkSettings",G_VARIANT_TYPE("(ssa(ss))")):NULL);
    changed |= replace_settings_value(&u->vpn_settings,state ? g_variant_lookup_value(state,"VpnSettings",G_VARIANT_TYPE("(sbas)")):NULL);
    if (changed || u->settings_available!=u->daemon_available) {
        settings_render(u);
    } else if (u->settings_list) {
        gtk_widget_set_sensitive(u->settings_list,u->daemon_available && !u->changing && !u->daemon_busy && !u->demo);
    }
}
static GVariant *demo_services(void) {
    g_autoptr(GBytes) bytes=g_resources_lookup_data("/org/nmctl/vpn-services.ini",G_RESOURCE_LOOKUP_FLAGS_NONE,NULL);
    g_autoptr(GKeyFile) catalog=g_key_file_new();
    if (!bytes || !g_key_file_load_from_bytes(catalog,bytes,G_KEY_FILE_NONE,NULL)) return NULL;
    g_auto(GStrv) names=g_key_file_get_groups(catalog,NULL);
    const char *profiles[]={"usb","default"};
    GVariantBuilder rows; g_variant_builder_init(&rows,G_VARIANT_TYPE("a(ssbuuu)"));
    for (guint p=0;p<G_N_ELEMENTS(profiles);p++) {
        for (guint i=0;names[i];i++) {
            g_auto(GStrv) allowed=g_key_file_get_string_list(catalog,names[i],"profiles",NULL,NULL);
            if (allowed ? g_strv_contains((const char *const *)allowed,profiles[p]) : g_str_equal(profiles[p],"default"))
                g_variant_builder_add(&rows,"(ssbuuu)",profiles[p],names[i],TRUE,0u,0u,0u);
        }
    }
    return g_variant_ref_sink(g_variant_builder_end(&rows));
}
static GtkWidget *settings_button(Ui *u) {
    GtkWidget *button=gtk_menu_button_new();
    gtk_menu_button_set_icon_name(GTK_MENU_BUTTON(button),"preferences-system-symbolic");
    gtk_widget_set_tooltip_text(button,"设置");
    gtk_accessible_update_property(GTK_ACCESSIBLE(button),GTK_ACCESSIBLE_PROPERTY_LABEL,"设置",-1);
    GtkWidget *popover=gtk_popover_new();
    GtkWidget *box=gtk_box_new(GTK_ORIENTATION_VERTICAL,8);
    u->settings_box=box;
    GtkWidget *scroll=gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll),GTK_POLICY_NEVER,GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_max_content_height(GTK_SCROLLED_WINDOW(scroll),420);
    gtk_scrolled_window_set_propagate_natural_height(GTK_SCROLLED_WINDOW(scroll),TRUE);
    u->settings_list=gtk_box_new(GTK_ORIENTATION_VERTICAL,6);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll),u->settings_list);
    gtk_box_append(GTK_BOX(box),scroll);
    u->settings_message=label("",NULL);
    gtk_widget_set_visible(u->settings_message,FALSE);
    gtk_box_append(GTK_BOX(box),u->settings_message);
    gtk_popover_set_child(GTK_POPOVER(popover),box);
    gtk_menu_button_set_popover(GTK_MENU_BUTTON(button),popover);
    if (u->demo) {
        u->services=demo_services();
        u->vpn_settings=g_variant_ref_sink(g_variant_new_parsed("('wg0-mullvad',true,['wg0-mullvad'])"));
        u->uplink_settings=g_variant_ref_sink(g_variant_new_parsed("('', 'enp2s0f0', [('enp2s0f0','ethernet')])"));
    }
    settings_render(u);
    return button;
}
static void activate(GtkApplication *application,gpointer data) {
    Ui *u=data; if (u->window) { gtk_window_present(GTK_WINDOW(u->window)); return; }
    u->window=gtk_application_window_new(application);
    gtk_window_set_icon_name(GTK_WINDOW(u->window),"org.nmctl.Gtk4");
    install_badge_style(gtk_widget_get_display(u->window));
    gtk_window_set_title(GTK_WINDOW(u->window),g_get_application_name()); gtk_window_set_default_size(GTK_WINDOW(u->window),900,720);
    GtkWidget *header=gtk_header_bar_new(); gtk_window_set_titlebar(GTK_WINDOW(u->window),header);
    g_autoptr(GFile) icon_file=g_file_new_for_uri("resource:///org/nmctl/org.nmctl.Gtk4.svg");
    g_autoptr(GIcon) icon=g_file_icon_new(icon_file);
    GtkWidget *app_icon=gtk_image_new_from_gicon(icon);
    gtk_image_set_pixel_size(GTK_IMAGE(app_icon),32);
    gtk_header_bar_pack_start(GTK_HEADER_BAR(header),app_icon);
    gtk_header_bar_pack_end(GTK_HEADER_BAR(header),settings_button(u));
    GtkWidget *box=gtk_box_new(GTK_ORIENTATION_VERTICAL,14);
    gtk_widget_set_margin_start(box,22); gtk_widget_set_margin_end(box,22);
    gtk_widget_set_margin_top(box,18); gtk_widget_set_margin_bottom(box,18);
    gtk_window_set_child(GTK_WINDOW(u->window),box);
    u->summary=label("正在读取共享接口…","title-1"); gtk_box_append(GTK_BOX(box),u->summary);
    u->uplink_label=label("正在连接 nmctl-daemon…","dim-label"); gtk_box_append(GTK_BOX(box),u->uplink_label);
    GtkWidget *scroll=gtk_scrolled_window_new(); u->scroll=scroll; gtk_widget_set_vexpand(scroll,TRUE);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll),GTK_POLICY_NEVER,GTK_POLICY_AUTOMATIC);
    u->list=gtk_list_box_new(); gtk_list_box_set_selection_mode(GTK_LIST_BOX(u->list),GTK_SELECTION_NONE);
    gtk_widget_add_css_class(u->list,"boxed-list"); gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll),u->list);
    u->empty_state=label("请先在系统网络设置中开启 Wi-Fi 热点，或将有线连接设为共享。",NULL);
    gtk_list_box_set_placeholder(GTK_LIST_BOX(u->list),u->empty_state);
    gtk_box_append(GTK_BOX(box),scroll);
    gtk_box_append(GTK_BOX(box),label("按设备切换直连与 Mullvad VPN，并同步切换普通 DNS。VPN 不可用时阻断 VPN 设备的互联网转发；加密 DNS 随所选出口转发。","dim-label"));
    u->status=label("客户端信息每 2 秒刷新；首次切换需管理员授权，本次界面会记住授权。",NULL); gtk_box_append(GTK_BOX(box),u->status);
    gtk_window_present(GTK_WINDOW(u->window));
    if (u->demo) {
        gtk_label_set_text(GTK_LABEL(u->uplink_label),"直连出口：enp2s0f0 · 演示模式，不修改网络"); refresh(u);
    } else {
        nm_client_new_async(NULL,nm_ready,u);
        g_dbus_proxy_new_for_bus(G_BUS_TYPE_SYSTEM,G_DBUS_PROXY_FLAGS_DO_NOT_LOAD_PROPERTIES,NULL,NMCTL_BUS,NMCTL_PATH,NMCTL_IFACE,NULL,proxy_ready,u);
    }
    u->timer=g_timeout_add_seconds(2,refresh,u);
}
static gboolean quit_demo(gpointer data) { g_application_quit(G_APPLICATION(((Ui*)data)->application)); return G_SOURCE_REMOVE; }
int main(int argc,char **argv) {
    /* Initialize before GLib caches the terminal character encoding. */
    setlocale(LC_ALL, "");
    g_set_application_name("LinkHub");
    gboolean demo=FALSE,smoke=FALSE;
    GOptionEntry options[]={
        {"demo",0,0,G_OPTION_ARG_NONE,&demo,"使用演示数据，不访问网络服务",NULL},
        {"smoke-test",0,0,G_OPTION_ARG_NONE,&smoke,"演示模式运行 3 秒后退出",NULL}, {NULL}
    };
    g_autoptr(GOptionContext) context=g_option_context_new("— GTK4 热点设备管理");
    g_option_context_add_main_entries(context,options,NULL); GError *error=NULL;
    if (!g_option_context_parse(context,&argc,&argv,&error)) { g_printerr("%s\n",error->message); g_error_free(error); return 1; }
    Ui u={.demo=demo || smoke};
    u.device_views=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,device_view_free);
    u.group_views=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,group_view_free);
    u.collapsed_shares=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,NULL);
    g_message("nmctl-gtk4 starting diagnostics=1 evidence=observed");
    u.logged_rows=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,g_free);
    u.routes=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,(GDestroyNotify)g_variant_unref);
    u.vpn=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,NULL);
    u.enabled=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,NULL);
    u.applied=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,g_free);
    u.samples=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,g_free);
    u.application=gtk_application_new("org.nmctl.Gtk4",G_APPLICATION_NON_UNIQUE);
    g_signal_connect(u.application,"activate",G_CALLBACK(activate),&u);
    if (smoke) g_timeout_add_seconds(3,quit_demo,&u);
    int result=g_application_run(G_APPLICATION(u.application),argc,argv);
    if (u.restore_handler) g_signal_handler_disconnect(u.restore_clock,u.restore_handler);
    g_clear_object(&u.restore_clock);
    /* Process exit also ends outstanding read-only worker requests. */
    g_clear_pointer(&u.services,g_variant_unref);
    g_clear_pointer(&u.vpn_settings,g_variant_unref);
    g_clear_pointer(&u.uplink_settings,g_variant_unref);
    g_clear_pointer(&u.offline_devices,g_hash_table_unref);
    return result;
}
