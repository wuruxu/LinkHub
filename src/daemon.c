#define G_LOG_DOMAIN "nmctl-daemon"
#include "nmctl.h"
#include <locale.h>
#include "policy.h"
#include "accounting.h"
#include "route.h"
#include "authorization.h"
#include "observe.h"
#include "exitprobe.h"
#include "netns.h"
#include "selections.h"
#include "diagnostics.h"
#define SELECTIONS_PATH "/var/lib/nmctl/devices.ini"
#define VPN_PATH "/var/lib/nmctl/vpn.ini"
#define UPLINK_PATH "/var/lib/nmctl/uplink.ini"
#include "config.h"
#include <curl/curl.h>
#include <json-glib/json-glib.h>
#include <polkit/polkit.h>
#include <glib-unix.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>

static const char xml[]=
"<node><interface name='" NMCTL_IFACE "'>"
"<method name='GetState'><arg type='a{sv}' direction='out'/></method>"
"<method name='SetBypass'><arg name='interface' type='s' direction='in'/>"
"<arg name='mac' type='s' direction='in'/><arg name='enabled' type='b' direction='in'/></method>"
"<method name='ForgetOfflineDevice'><arg name='interface' type='s' direction='in'/><arg name='mac' type='s' direction='in'/></method>"
"<method name='SetVpnInterface'><arg name='interface' type='s' direction='in'/></method>"
"<method name='SetUplink'><arg name='interface' type='s' direction='in'/></method>"
"<method name='SetServiceEnabled'><arg name='profile' type='s' direction='in'/><arg name='service' type='s' direction='in'/>"
"<arg name='enabled' type='b' direction='in'/></method>"
"<signal name='Changed'/></interface></node>";

typedef struct {
    NMClient *nm; PolkitAuthority *authority; GDBusConnection *bus;
    AuthorizationCache *authorizations;
    GMainLoop *loop; Policy policy; GHashTable *enabled;
    char *preferred,*saved_vpn,*message;
    GVariant *vpn_choices;
    gboolean busy,maintenance,quitting,monitoring,vpn_available,vpn_known,message_problem;
    GDBusMethodInvocation *queued;
    Accounting accounting;
    Observer *observer;
    ExitProbe exits[2];
    gboolean probing,probe_allowed;
    guint64 evidence_epoch,observation_serial;
    gint64 probe_started;
    GPtrArray *shares;
    gint64 shares_at,routes_at;
    GVariant *routes;
    guint64 route_generation,request_seq,last_request,logged_state_request,last_route_request;
    char *last_route_summary;
} App;
typedef struct {
    App *app; GDBusMethodInvocation *invocation;
    char *iface,*mac,*key,*warning,*profile,*service,*requested_iface; gboolean vpn_setting,enable,forget,share_active,wired,vpn_checked,attempted;
    Uplink *uplink; GHashTable *next; GPtrArray *reset_sources,*changed,*restore_shares;
    guint64 id;
} Operation;
static gboolean monitor_tick(gpointer data);
static void method(GDBusConnection *,const char *,const char *,const char *,const char *,GVariant *,GDBusMethodInvocation *,gpointer);
static void invalidate_device(App *a,const char *device) {
    observer_forget_device(a->observer,device,g_get_monotonic_time());
    if (!a->routes) return;
    GVariantBuilder list; g_variant_builder_init(&list,G_VARIANT_TYPE("aa{sv}"));
    for (gsize i=0;i<g_variant_n_children(a->routes);i++) {
        g_autoptr(GVariant) entry=g_variant_get_child_value(a->routes,i); const char *key="";
        g_variant_lookup(entry,"Key","&s",&key);
        GVariantDict dict; g_variant_dict_init(&dict,entry);
        if (!g_strcmp0(key,device)) {
            const char *fields[]={"ObservedMode","Observed4","Observed6"};
            for (guint j=0;j<3;j++) g_variant_dict_insert(&dict,fields[j],"s","unknown");
            g_variant_dict_insert(&dict,"ObservationValidUntil","x",(gint64)0);
            g_variant_dict_insert(&dict,"ObservationDetail","s","等待此设备切换后的新流量证据");
        }
        g_variant_builder_add_value(&list,g_variant_dict_end(&dict));
    }
    g_variant_unref(a->routes); a->routes=g_variant_ref_sink(g_variant_builder_end(&list));
}
static void emit(App *a) {
    if (a->bus) g_dbus_connection_emit_signal(a->bus,NULL,NMCTL_PATH,NMCTL_IFACE,"Changed",NULL,NULL);
}
static GHashTable *copy_keys(GHashTable *old) {
    GHashTable *next=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,NULL);
    GHashTableIter it; gpointer key,value; g_hash_table_iter_init(&it,old);
    while (g_hash_table_iter_next(&it,&key,&value)) g_hash_table_insert(next,g_strdup(key),value);
    return next;
}
static void operation_free(Operation *o) {
    g_clear_object(&o->invocation); g_free(o->iface); g_free(o->mac); g_free(o->key); g_free(o->warning); g_free(o->profile); g_free(o->service); g_free(o->requested_iface);
    uplink_free(o->uplink); g_clear_pointer(&o->next,g_hash_table_unref);
    g_clear_pointer(&o->restore_shares,g_ptr_array_unref);
    g_clear_pointer(&o->reset_sources,g_ptr_array_unref); g_clear_pointer(&o->changed,g_ptr_array_unref); g_free(o);
}
static gboolean needs_restore(JsonObject *known,const char *key) {
    if (!known || !json_object_has_member(known,key)) return TRUE;
    JsonObject *d=json_object_get_object_member(known,key);
    /* New helpers own their retry/backoff state. Older incomplete records need
     * the persisted selection supplied once to resume a partial creation. */
    if (json_object_has_member(d,"recovery_mode")) return FALSE;
    const char *mode=json_object_get_string_member_with_default(d,"mode","");
    return !json_object_get_boolean_member_with_default(d,"created",FALSE) ||
        (strcmp(mode,"direct") && strcmp(mode,"vpn"));
}
static void restore_missing(Operation *o) {
    g_autoptr(JsonParser) state=netns_state(); JsonObject *known=NULL;
    if (state && JSON_NODE_HOLDS_OBJECT(json_parser_get_root(state)))
        known=json_object_get_object_member(json_node_get_object(json_parser_get_root(state)),"devices");
    for (guint i=0;o->restore_shares && i<o->restore_shares->len;i++) {
        SharedNetwork *h=o->restore_shares->pdata[i]; g_autoptr(GError) error=NULL;
        GHashTableIter it; gpointer selected;
        gboolean missing=FALSE;
        g_autofree char *prefix=g_strconcat(h->iface,"/",NULL);
        g_hash_table_iter_init(&it,o->next);
        while (g_hash_table_iter_next(&it,&selected,NULL)) {
            if (g_str_has_prefix(selected,prefix) && needs_restore(known,selected)) {
                missing=TRUE; break;
            }
        }
        if (!missing) continue;
        g_autoptr(GPtrArray) clients=h->wired ? wired_read(h->iface,&error):stations_read(h->iface,&error);
        if (!clients) continue;
        if (!h->wired) clients_add_neighbors(h->iface,clients);
        for (guint j=0;j<clients->len;j++) {
            Client *c=clients->pdata[j]; g_autofree char *key=g_strdup_printf("%s/%s",h->iface,c->mac);
            gpointer mode=g_hash_table_lookup(o->next,key);
            if (!mode || !needs_restore(known,key)) continue;
            g_autoptr(GPtrArray) ips=client_ipv4_neighbors(c);
            if (!ips->len) continue; /* Recheck when the device has a valid mapping. */
            g_autoptr(GError) apply_error=NULL;
            if (!netns_apply(&o->app->policy,o->uplink,key,mode!=POLICY_MODE_VPN,ips,NULL,NULL,&apply_error)) {
                g_free(o->warning); o->warning=g_strdup_printf("恢复 %s 失败：%s",key,apply_error->message);
            }
        }
    }
}
static void worker(GTask *task,gpointer source,gpointer task_data,GCancellable *cancel) {
    (void)source; (void)cancel; Operation *o=task_data; GError *error=NULL;
    if (o->requested_iface) {
        if (o->vpn_setting) {
            Policy proposed={.runner=policy_run,.vpn_iface=o->requested_iface,.require_wireguard=TRUE};
            if (!policy_probe_vpn(&proposed,&error)) {
                g_task_return_error(task,error); return;
            }
            if (!proposed.vpn_up) {
                g_task_return_new_error(task,G_IO_ERROR,G_IO_ERROR_NOT_CONNECTED,
                    "%s 不是具有 IPv4 默认路由的可用 WireGuard 接口",o->requested_iface);
                return;
            }
            if (!exit_probe_check_dns(o->requested_iface,o->app->policy.vpn_dns,&error)) {
                g_task_return_new_error(task,G_IO_ERROR,G_IO_ERROR_FAILED,
                    "无法通过 %s 验证 VPN DNS %s：%s",o->requested_iface,o->app->policy.vpn_dns,
                    error ? error->message:"未收到 DNS 应答");
                g_clear_error(&error);
                return;
            }
        }
        if (interface_preference_save(o->vpn_setting ? VPN_PATH:UPLINK_PATH,o->vpn_setting ? "VPN":"Uplink",o->requested_iface,&error))
            g_task_return_boolean(task,TRUE);
        else g_task_return_error(task,error);
        return;
    }
    if (o->profile) {
        if (netns_service_settings(o->profile,o->service,o->enable,&error)) g_task_return_boolean(task,TRUE);
        else g_task_return_error(task,error);
        return;
    }
    if (o->forget) {
        if (o->share_active) {
            g_autoptr(GPtrArray) clients=o->wired ? wired_read(o->iface,&error):stations_read(o->iface,&error);
            if (!clients) { g_task_return_error(task,error); return; }
            if (selection_client_present(clients,o->mac)) {
                g_task_return_new_error(task,G_IO_ERROR,G_IO_ERROR_BUSY,"设备已重新出现，保留其配置");
                return;
            }
        }
        o->attempted=TRUE;
        if (netns_forget(o->key,&error) && selections_save(SELECTIONS_PATH,o->next,&error))
            g_task_return_boolean(task,TRUE);
        else g_task_return_error(task,error);
        return;
    }
    if (o->invocation) {
        GPtrArray *clients=o->wired ? wired_read(o->iface,&error):stations_read(o->iface,&error);
        if (!clients) {
            g_message("request=%" G_GUINT64_FORMAT " phase=device-validation result=failed error=%s",o->id,error->message);
            g_task_return_error(task,error); return;
        }
        if (!o->wired) clients_add_neighbors(o->iface,clients);
        gboolean found=FALSE;
        o->reset_sources=g_ptr_array_new_with_free_func(g_free);
        for (guint i=0;i<clients->len;i++) {
            Client *c=clients->pdata[i];
            if (g_strcmp0(c->mac,o->mac) || (o->wired && !c->neighbor_valid)) continue;
            found=TRUE;
            g_autoptr(GPtrArray) ips=client_ipv4_neighbors(c);
            for (guint j=0;j<ips->len;j++) g_ptr_array_add(o->reset_sources,g_strdup(ips->pdata[j]));
        }
        g_message("request=%" G_GUINT64_FORMAT " phase=device-validation wired=%d found=%d ipv4_sources=%u",o->id,o->wired,found,o->reset_sources->len);
        g_ptr_array_unref(clients);
        if (!found) { g_task_return_new_error(task,G_IO_ERROR,G_IO_ERROR_NOT_FOUND,"未找到设备的有效关联或邻居映射，请让设备先访问共享网络"); return; }
        if (!o->reset_sources->len) {
            g_task_return_new_error(task,G_IO_ERROR,G_IO_ERROR_NOT_CONNECTED,"等待设备地址：尚无有效 IPv4 邻居地址，未执行切换；已保存的模式保持不变"); return;
        }
    }
    o->app->policy.request_id=o->id;
    o->vpn_checked=policy_probe_vpn(&o->app->policy,&error);
    if (o->vpn_checked && !o->invocation) restore_missing(o);
    o->attempted=o->vpn_checked;
    gboolean ok=o->vpn_checked && netns_apply(&o->app->policy,o->uplink,o->invocation ? o->key:NULL,
        o->enable,o->reset_sources,&o->changed,&o->warning,&error);
    o->app->policy.request_id=0;
    if (!ok) g_task_return_error(task,error); else g_task_return_boolean(task,TRUE);
}
static gboolean reconcile(gpointer data);
static void completed(GObject *source,GAsyncResult *result,gpointer data) {
    (void)source; (void)data;
    GTask *task=G_TASK(result); Operation *o=g_task_get_task_data(task); App *a=o->app;
    GError *error=NULL; gboolean ok=g_task_propagate_boolean(task,&error);
    a->busy=FALSE; a->maintenance=FALSE;
    if (o->id) {
        a->logged_state_request=0;
        g_message("request=%" G_GUINT64_FORMAT " phase=completed result=%s method=%s error=%s",o->id,ok ? "ok":"failed",g_dbus_method_invocation_get_method_name(o->invocation),error ? error->message:"none");
    }
    if (o->invocation && o->attempted) invalidate_device(a,o->key);
    for (guint i=0;o->changed && i<o->changed->len;i++) invalidate_device(a,o->changed->pdata[i]);
    if (o->vpn_checked) { a->vpn_known=TRUE; a->vpn_available=a->policy.vpn_up; }
    g_autofree char *previous_message=g_steal_pointer(&a->message);
    if (ok) {
        if (o->requested_iface) {
            if (o->vpn_setting) {
                g_free(a->saved_vpn);
                a->saved_vpn=g_strdup(o->requested_iface);
                a->policy.vpn_iface=a->saved_vpn;
                a->policy.require_wireguard=TRUE;
                a->policy.vpn_up=FALSE;
                a->vpn_known=FALSE; a->vpn_available=FALSE;
            } else {
                g_free(a->preferred);
                a->preferred=g_strdup(o->requested_iface);
            }
            a->evidence_epoch++;
            g_clear_pointer(&a->routes,g_variant_unref);
            a->routes_at=0;
            exit_probe_clear(&a->exits[0]); exit_probe_clear(&a->exits[1]);
            a->probe_allowed=FALSE; a->probe_started=0;
        }
        if (o->next) { g_hash_table_unref(a->enabled); a->enabled=g_steal_pointer(&o->next); }
        a->message=g_strdup(o->forget ? "已忘记离线设备，下次连接将使用系统默认策略" :
            o->vpn_setting ? "已验证 VPN DNS 并保存接口设置" : o->requested_iface ? "已保存物理出口设置" : o->profile ? "已保存分流服务设置" : (o->invocation ? "设备独立网络已更新；仅重置该设备的连接和验证记录":"设备独立网络与 DNS 已检查"));
        if (o->invocation && !o->forget && !o->profile && !o->requested_iface) {
            g_autoptr(GError) save_error=NULL;
            if (!selections_save(SELECTIONS_PATH,a->enabled,&save_error)) {
                g_free(o->warning); o->warning=g_strdup_printf("已切换，但保存模式失败：%s",save_error->message);
            }
        }
        if (o->warning) { g_free(a->message); a->message=g_strdup(o->warning); }
        if (o->invocation) g_dbus_method_invocation_return_value(o->invocation,NULL);
    } else {
        a->message=g_strdup(error->message);
        if (o->invocation) g_dbus_method_invocation_return_gerror(o->invocation,error);
        if (o->invocation || g_strcmp0(previous_message,error->message)) g_warning("%s",error->message);
        g_error_free(error);
    }
    if (o->id && o->key) {
        gpointer selected=g_hash_table_lookup(a->enabled,o->key);
        g_message("request=%" G_GUINT64_FORMAT " phase=committed-state mode=%s generation=%" G_GUINT64_FORMAT " routes_at=%" G_GINT64_FORMAT,o->id,selected==POLICY_MODE_VPN ? "vpn":(selected ? "direct":"unset"),a->route_generation,a->routes_at);
    }
    a->message_problem=!ok || o->warning!=NULL;
    emit(a);
    if (a->quitting) { if (!a->monitoring && !a->probing) g_main_loop_quit(a->loop); }
    else if (a->queued) {
        GDBusMethodInvocation *inv=g_steal_pointer(&a->queued);
        method(a->bus,g_dbus_method_invocation_get_sender(inv),NMCTL_PATH,NMCTL_IFACE,g_dbus_method_invocation_get_method_name(inv),g_dbus_method_invocation_get_parameters(inv),inv,a);
        g_object_unref(inv);
    } else if ((o->profile || o->requested_iface) && ok) {
        reconcile(a);
        monitor_tick(a);
    }
    else if (o->invocation) monitor_tick(a);

}
static void start(Operation *o) {
    o->app->busy=TRUE; o->app->maintenance=o->invocation==NULL;
    o->app->route_generation++;
    if (o->id) g_message("request=%" G_GUINT64_FORMAT " phase=worker-start generation=%" G_GUINT64_FORMAT,o->id,o->app->route_generation);
    GTask *task=g_task_new(NULL,NULL,completed,NULL);
    g_task_set_task_data(task,o,(GDestroyNotify)operation_free);
    g_task_run_in_thread(task,worker); g_object_unref(task); emit(o->app);
}
static gboolean share_exists(App *a,const char *iface) {
    return network_device_is_shared(nm_client_get_device_by_iface(a->nm,iface));
}
static void reject_operation(Operation *o) {
    App *a=o->app; a->busy=FALSE; operation_free(o); emit(a);
    if (a->quitting) { if (!a->monitoring && !a->probing) g_main_loop_quit(a->loop); } else reconcile(a);
}
static void apply_authorized(Operation *o) {
    App *a=o->app; GError *error=NULL;
    if (a->quitting) {
        g_message("request=%" G_GUINT64_FORMAT " phase=rejected reason=stopping",o->id);
        g_dbus_method_invocation_return_error(o->invocation,G_IO_ERROR,G_IO_ERROR_CLOSED,"服务正在停止"); goto reject;
    }
    if (!o->vpn_setting && o->requested_iface && *o->requested_iface) {
        o->uplink=network_uplink(a->nm,o->requested_iface,a->policy.vpn_iface,&error);
        if (!o->uplink) {
            g_dbus_method_invocation_return_gerror(o->invocation,error);
            g_clear_error(&error);
            goto reject;
        }
    }
    if (o->profile || o->requested_iface) { start(o); return; }
    if (o->forget) {
        if (!nm_client_get_nm_running(a->nm)) {
            g_dbus_method_invocation_return_error(o->invocation,G_IO_ERROR,G_IO_ERROR_NOT_CONNECTED,"无法确认设备是否离线");
            goto reject;
        }
        if (!g_hash_table_contains(a->enabled,o->key)) {
            g_dbus_method_invocation_return_value(o->invocation,NULL);
            goto reject;
        }
        o->share_active=share_exists(a,o->iface);
        o->wired=NM_IS_DEVICE_ETHERNET(nm_client_get_device_by_iface(a->nm,o->iface));
        o->next=copy_keys(a->enabled);
        g_hash_table_remove(o->next,o->key);
        start(o); return;
    }
    if (!share_exists(a,o->iface)) {
        g_message("request=%" G_GUINT64_FORMAT " phase=rejected reason=not-shared-interface iface=%s",o->id,o->iface);
        g_dbus_method_invocation_return_error(o->invocation,G_IO_ERROR,G_IO_ERROR_NOT_FOUND,"该接口不是已启用的 Wi-Fi 或有线共享接口（需要 IPv4 shared 模式）"); goto reject;
    }
    o->wired=NM_IS_DEVICE_ETHERNET(nm_client_get_device_by_iface(a->nm,o->iface));
    o->next=copy_keys(a->enabled);
    g_hash_table_insert(o->next,g_strdup(o->key),o->enable ? GINT_TO_POINTER(1):POLICY_MODE_VPN);
    if (g_hash_table_size(o->next)) {
        o->uplink=network_uplink(a->nm,a->preferred,a->policy.vpn_iface,&error);
        if (!o->uplink) { g_message("request=%" G_GUINT64_FORMAT " phase=rejected reason=no-uplink error=%s",o->id,error->message); g_dbus_method_invocation_return_gerror(o->invocation,error); g_clear_error(&error); goto reject; }

    }
    start(o); return;
reject:
    reject_operation(o);
}
static void authorized(GObject *source,GAsyncResult *result,gpointer data) {
    Operation *o=data; App *a=o->app; g_autoptr(GError) error=NULL;
    g_autoptr(PolkitAuthorizationResult) auth=polkit_authority_check_authorization_finish(POLKIT_AUTHORITY(source),result,&error);
    const char *sender=g_dbus_method_invocation_get_sender(o->invocation);
    gboolean allowed=auth && polkit_authorization_result_get_is_authorized(auth);
    g_message("request=%" G_GUINT64_FORMAT " phase=authorization source=polkit caller=%s authorized=%d error=%s",o->id,sender,allowed,error ? error->message:"none");
    if (!allowed) {
        authorization_cache_forget(a->authorizations,sender);
        g_dbus_method_invocation_return_error(o->invocation,G_IO_ERROR,G_IO_ERROR_PERMISSION_DENIED,"授权失败：%s",error ? error->message:"未获得管理员授权");
        reject_operation(o); return;
    }
    if (!authorization_cache_grant(a->authorizations,sender)) {
        g_dbus_method_invocation_return_error(o->invocation,G_IO_ERROR,G_IO_ERROR_CLOSED,"发起授权的界面连接已断开，请重新打开界面");
        reject_operation(o); return;
    }
    apply_authorized(o);
}
typedef struct { App *app; GPtrArray *shares; char *physical,*vpn_iface; gboolean require_wireguard; GVariant *routes,*vpn_choices; guint64 generation,evidence_epoch,serial; gboolean vpn_known,vpn_available,probe_allowed; } Monitor;
static void monitor_free(Monitor *m) { g_ptr_array_unref(m->shares); g_free(m->physical); g_free(m->vpn_iface); g_clear_pointer(&m->vpn_choices,g_variant_unref); g_clear_pointer(&m->routes,g_variant_unref); g_free(m); }
typedef struct { App *app; guint64 epoch,serial; char *vpn_iface; ExitProbe exits[2]; } ProbeTask;
static void probe_free(ProbeTask *p) { g_free(p->vpn_iface); exit_probe_clear(&p->exits[0]); exit_probe_clear(&p->exits[1]); g_free(p); }
static void exit_worker(GTask *task,gpointer source,gpointer data,GCancellable *cancel) {
    (void)source; (void)cancel; ProbeTask *p=data;
    exit_probe_run(&p->exits[0],p->vpn_iface,p->app->policy.vpn_dns,4);
    exit_probe_run(&p->exits[1],p->vpn_iface,p->app->policy.vpn_dns,6);
    g_task_return_boolean(task,TRUE);
}
static void exit_done(GObject *source,GAsyncResult *result,gpointer data) {
    (void)source; (void)data; ProbeTask *p=g_task_get_task_data(G_TASK(result)); App *a=p->app;
    a->probing=FALSE;
    if (a->probe_allowed && p->epoch==a->evidence_epoch && p->serial==a->observation_serial) {
        for (guint i=0;i<2;i++) { exit_probe_clear(&a->exits[i]); a->exits[i]=p->exits[i]; memset(&p->exits[i],0,sizeof p->exits[i]); }
        emit(a);
    } else g_message("phase=exit-probe result=discarded reason=network-or-policy-changed");
    if (a->quitting && !a->busy && !a->monitoring) g_main_loop_quit(a->loop);
}
static void start_exit_probe(App *a) {
    if (a->probing || !a->probe_allowed || a->quitting || a->busy || g_get_monotonic_time()-a->probe_started<10*G_USEC_PER_SEC) return;
    ProbeTask *p=g_new0(ProbeTask,1); p->app=a; p->epoch=a->evidence_epoch; p->serial=a->observation_serial; p->vpn_iface=g_strdup(a->policy.vpn_iface);
    a->probe_started=g_get_monotonic_time(); a->probing=TRUE;
    GTask *task=g_task_new(NULL,NULL,exit_done,NULL); g_task_set_task_data(task,p,(GDestroyNotify)probe_free);
    g_task_run_in_thread(task,exit_worker); g_object_unref(task);
}
/* Flowtable offload skips the normal hooks. Never silently certify partial data. */
static gboolean observation_environment(char **network,const char *vpn,GError **error) {
    const char *rules[]={NFT_PATH,"-j","list","ruleset",NULL};
    g_autofree char *text=NULL,*pub=NULL,*endpoints=NULL,*links=NULL;
    if (!policy_run(rules,NULL,&text,error,NULL)) return FALSE;
    g_autoptr(JsonParser) parser=json_parser_new();
    if (!json_parser_load_from_data(parser,text,-1,error)) return FALSE;
    JsonNode *root=json_parser_get_root(parser);
    if (!JSON_NODE_HOLDS_OBJECT(root)) goto invalid;
    JsonNode *node=json_object_get_member(json_node_get_object(root),"nftables");
    if (!node || !JSON_NODE_HOLDS_ARRAY(node)) goto invalid;
    JsonArray *array=json_node_get_array(node);
    for (guint i=0;i<json_array_get_length(array);i++) {
        JsonNode *item=json_array_get_element(array,i);
        if (JSON_NODE_HOLDS_OBJECT(item) && json_object_has_member(json_node_get_object(item),"flowtable")) {
            g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_NOT_SUPPORTED,"检测到 flowtable 卸载，普通转发钩子可能漏掉流量，状态不予确认"); return FALSE;
        }
    }
    /* Public key and endpoint only. Never read a WireGuard private key/dump. */
    const char *key[]={WG_PATH,"show",vpn,"public-key",NULL};
    const char *peers[]={WG_PATH,"show",vpn,"endpoints",NULL};
    const char *addresses[]={IP_PATH,"-j","address","show","dev",vpn,NULL};
    if (!policy_run(key,NULL,&pub,NULL,NULL) || !policy_run(peers,NULL,&endpoints,NULL,NULL) ||
        !policy_run(addresses,NULL,&links,NULL,NULL) || !json_parser_load_from_data(parser,links,-1,NULL)) {
        *network=g_strdup("VPN identity unavailable"); return TRUE;
    }
    root=json_parser_get_root(parser);
    if (!JSON_NODE_HOLDS_ARRAY(root)) { *network=g_strdup("VPN identity unavailable"); return TRUE; }
    /* Address lifetimes count down continuously; only identity/state goes into the key. */
    GString *identity=g_string_new(pub); g_string_append(identity,endpoints);
    array=json_node_get_array(root);
    for (guint i=0;i<json_array_get_length(array);i++) {
        JsonNode *item=json_array_get_element(array,i); if (!JSON_NODE_HOLDS_OBJECT(item)) continue;
        JsonObject *link=json_node_get_object(item);
        JsonNode *flags=json_object_get_member(link,"flags");
        if (flags) { g_autofree char *flags_text=json_to_string(flags,FALSE); g_string_append(identity,flags_text); }
        JsonNode *info=json_object_get_member(link,"addr_info");
        if (!info || !JSON_NODE_HOLDS_ARRAY(info)) continue;
        JsonArray *ips=json_node_get_array(info);
        for (guint j=0;j<json_array_get_length(ips);j++) {
            JsonNode *ip=json_array_get_element(ips,j); if (!JSON_NODE_HOLDS_OBJECT(ip)) continue;
            g_string_append_c(identity,'|'); g_string_append(identity,json_object_get_string_member_with_default(json_node_get_object(ip),"local",""));
        }
    }
    *network=g_string_free(identity,FALSE); return TRUE;
invalid:
    g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_INVALID_DATA,"无法核验监测环境"); return FALSE;
}
static GVariant *merge_observations(GVariant *routes,GVariant *observed) {
    GVariantBuilder list; g_variant_builder_init(&list,G_VARIANT_TYPE("aa{sv}"));
    for (gsize i=0;i<g_variant_n_children(routes);i++) {
        g_autoptr(GVariant) route=g_variant_get_child_value(routes,i);
        GVariantDict dict; g_variant_dict_init(&dict,route);
        if (i<g_variant_n_children(observed)) {
            g_autoptr(GVariant) entry=g_variant_get_child_value(observed,i);
            GVariantIter it; const char *key; GVariant *value; g_variant_iter_init(&it,entry);
            while (g_variant_iter_next(&it,"{&sv}",&key,&value)) { g_variant_dict_insert_value(&dict,key,value); g_variant_unref(value); }
        }
        g_variant_builder_add_value(&list,g_variant_dict_end(&dict));
    }
    return g_variant_ref_sink(g_variant_builder_end(&list));
}
static void monitor_worker(GTask *task,gpointer source,gpointer data,GCancellable *cancel) {
    (void)source; (void)cancel; Monitor *m=data;
    GPtrArray *clients=g_ptr_array_new();
    g_autoptr(GPtrArray) route_clients=g_ptr_array_new();
    for (guint i=0;i<m->shares->len;i++) {
        SharedNetwork *h=m->shares->pdata[i]; GError *e=NULL;
        h->clients=h->wired ? wired_read(h->iface,&e):stations_read(h->iface,&e);
        if (!h->clients) { h->error=g_strdup(e->message); g_clear_error(&e); continue; }
        if (!h->wired) { clients_add_neighbors(h->iface,h->clients); clients_add_names(h->clients); }
        for (guint j=0;j<h->clients->len;j++) {
            g_ptr_array_add(route_clients,h->clients->pdata[j]);
            if (h->wired) g_ptr_array_add(clients,h->clients->pdata[j]);
        }
    }
    Policy probe={.runner=policy_run,.vpn_iface=m->vpn_iface,.require_wireguard=m->require_wireguard};
    GError *probe_error=NULL;
    m->vpn_known=policy_probe_interfaces(&probe,&m->vpn_choices,&probe_error); m->vpn_available=probe.vpn_up;
    g_clear_error(&probe_error);
    g_autoptr(JsonParser) ns_state=netns_state();
    g_autoptr(GHashTable) managed=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,NULL);
    if (ns_state && JSON_NODE_HOLDS_OBJECT(json_parser_get_root(ns_state))) {
        JsonObject *devices=json_object_get_object_member(json_node_get_object(json_parser_get_root(ns_state)),"devices");
        if (devices) { GList *keys=json_object_get_members(devices); for (GList *it=keys;it;it=it->next) g_hash_table_add(managed,g_strdup(it->data)); g_list_free(keys); }
    }
    m->routes=route_states_read_filtered(policy_run,NULL,route_clients,m->physical,m->vpn_iface,managed);
    g_autofree char *network=NULL; g_autoptr(GError) observation_error=NULL;
    gboolean safe=observation_environment(&network,m->vpn_iface,&observation_error);
    gboolean wireguard_known=network && strcmp(network,"VPN identity unavailable");
    /* A v4 routing failure must not suppress an independent v6 probe. */
    m->probe_allowed=route_clients->len && wireguard_known;
    g_autofree char *identity=g_strdup_printf("%d|%s",m->vpn_available,network ?: "unknown");
    if (!safe) observer_unavailable(m->app->observer,observation_error->message);
    else if (!observer_update(m->app->observer,route_clients,m->physical,wireguard_known ? m->vpn_iface:NULL,m->app->policy.direct_server,m->evidence_epoch,identity,&observation_error))
        g_warning("phase=observer-update result=unknown error=%s",observation_error->message);
    m->serial=observer_serial(m->app->observer);
    netns_observer_aliases(ns_state,m->app->observer);
    g_autoptr(GVariant) observed=observer_snapshot(m->app->observer,route_clients,g_get_monotonic_time());
    GVariant *merged=merge_observations(m->routes,observed); g_variant_unref(m->routes); m->routes=netns_routes(ns_state,merged); g_variant_unref(merged);
    clients_add_mdns(route_clients);
    clients_add_identity(route_clients);
    GError *e=NULL;
    if (!accounting_update(&m->app->accounting,clients,&e)) {
        for (guint i=0;i<m->shares->len;i++) {
            SharedNetwork *h=m->shares->pdata[i];
            if (!h->error) h->error=g_strdup_printf("流量统计不可用：%s",e->message);
        }
        g_clear_error(&e);
    }
    g_ptr_array_unref(clients); g_task_return_boolean(task,TRUE);
}
static char *route_summary(GVariant *routes) {
    GString *s=g_string_new(NULL);
    const char *fields[]={"Key","RuleMode","ObservedMode","Observed4","Observed6"};
    for (gsize i=0;i<g_variant_n_children(routes);i++) {
        g_autoptr(GVariant) entry=g_variant_get_child_value(routes,i);
        for (guint j=0;j<G_N_ELEMENTS(fields);j++) {
            const char *text=""; g_variant_lookup(entry,fields[j],"&s",&text);
            g_string_append_printf(s,"%s%s",j ? "/":" ",text);
        }
    }
    return g_string_free(s,FALSE);
}
static void monitor_done(GObject *source,GAsyncResult *result,gpointer data) {
    (void)source; (void)data; Monitor *m=g_task_get_task_data(G_TASK(result)); App *a=m->app;
    g_clear_pointer(&a->shares,g_ptr_array_unref); a->shares=g_ptr_array_ref(m->shares);
    a->shares_at=g_get_monotonic_time();
    if (m->evidence_epoch==a->evidence_epoch) {
        g_clear_pointer(&a->vpn_choices,g_variant_unref);
        a->vpn_choices=g_steal_pointer(&m->vpn_choices);
    }
    if (m->generation==a->route_generation && m->evidence_epoch==a->evidence_epoch && !a->busy) {
        if (a->observation_serial!=m->serial || !m->probe_allowed) {
            exit_probe_clear(&a->exits[0]); exit_probe_clear(&a->exits[1]); a->probe_started=0;
        }
        a->observation_serial=m->serial; a->probe_allowed=m->probe_allowed;
        g_clear_pointer(&a->routes,g_variant_unref); a->routes=g_variant_ref(m->routes);
        a->routes_at=a->shares_at; a->vpn_known=m->vpn_known; a->vpn_available=m->vpn_available;
        if (a->last_request) {
            g_autofree char *summary=route_summary(m->routes);
            if (a->last_route_request!=a->last_request || g_strcmp0(summary,a->last_route_summary)) {
                g_autofree char *full=g_variant_print(m->routes,FALSE);
                g_debug("phase=route-snapshot detail=%.8192s",full);
                g_message("request=%" G_GUINT64_FORMAT " phase=route-snapshot accepted=true generation=%" G_GUINT64_FORMAT " vpn_known=%d vpn_up=%d routes=%.4096s",a->last_request,a->route_generation,a->vpn_known,a->vpn_available,summary);
                g_free(a->last_route_summary); a->last_route_summary=g_steal_pointer(&summary);
                a->last_route_request=a->last_request;
            }
        }
    } else if (a->last_request) {
        g_message("request=%" G_GUINT64_FORMAT " phase=route-snapshot accepted=false snapshot_generation=%" G_GUINT64_FORMAT " current_generation=%" G_GUINT64_FORMAT " busy=%d",a->last_request,m->generation,a->route_generation,a->busy);
    }
    a->monitoring=FALSE; emit(a);
    if (a->quitting && !a->busy && !a->probing) g_main_loop_quit(a->loop);
    else start_exit_probe(a);
}
static gboolean monitor_tick(gpointer data) {
    App *a=data;
    if (a->monitoring || a->quitting || a->busy) return G_SOURCE_CONTINUE;
    Monitor *m=g_new0(Monitor,1); m->app=a; m->shares=network_shares(a->nm); m->generation=a->route_generation;
    m->evidence_epoch=a->evidence_epoch;
    m->vpn_iface=g_strdup(a->policy.vpn_iface); m->require_wireguard=a->policy.require_wireguard;
    Uplink *uplink=network_uplink(a->nm,a->preferred,a->policy.vpn_iface,NULL);
    m->physical=uplink ? g_strdup(uplink->iface):NULL; uplink_free(uplink);
    a->monitoring=TRUE;
    GTask *task=g_task_new(NULL,NULL,monitor_done,NULL);
    g_task_set_task_data(task,m,(GDestroyNotify)monitor_free); g_task_run_in_thread(task,monitor_worker); g_object_unref(task);
    return G_SOURCE_CONTINUE;
}
static void method(GDBusConnection *connection,const char *sender,const char *path,const char *interface,const char *name,GVariant *params,GDBusMethodInvocation *inv,gpointer data) {
    (void)connection; (void)path; (void)interface; App *a=data;
    if (!strcmp(name,"GetState")) {
        GVariantBuilder b,keys,vpn_keys; g_variant_builder_init(&b,G_VARIANT_TYPE_VARDICT);
        g_variant_builder_init(&keys,G_VARIANT_TYPE("as"));
        g_variant_builder_init(&vpn_keys,G_VARIANT_TYPE("as"));
        GHashTableIter it; gpointer key,value; g_hash_table_iter_init(&it,a->enabled);
        while (g_hash_table_iter_next(&it,&key,&value)) g_variant_builder_add(value==POLICY_MODE_VPN ? &vpn_keys:&keys,"s",(char*)key);
        GError *error=NULL; Uplink *u=network_uplink(a->nm,a->preferred,a->policy.vpn_iface,&error);
        g_variant_builder_add(&b,"{sv}","LastRequest",g_variant_new_uint64(a->last_request));
        g_variant_builder_add(&b,"{sv}","Enabled",g_variant_builder_end(&keys));
        g_variant_builder_add(&b,"{sv}","Vpn",g_variant_builder_end(&vpn_keys));
        g_autoptr(JsonParser) ns_state=netns_state();
        GVariant *services=netns_service_status(ns_state);
        if (services) g_variant_builder_add(&b,"{sv}","ServiceSettings",services);
        g_variant_builder_add(&b,"{sv}","CanForgetOffline",g_variant_new_boolean(TRUE));
        if (a->shares && nm_client_get_nm_running(a->nm) && g_get_monotonic_time()-a->shares_at<=10*G_USEC_PER_SEC)
            g_variant_builder_add(&b,"{sv}","OfflineDevices",selections_offline(a->enabled,a->shares));
        g_autoptr(GHashTable) applied=netns_applied_modes(ns_state);
        GVariantBuilder applied_modes; g_variant_builder_init(&applied_modes,G_VARIANT_TYPE("a{ss}"));
        g_hash_table_iter_init(&it,applied);
        while (g_hash_table_iter_next(&it,&key,&value)) g_variant_builder_add(&applied_modes,"{ss}",(char*)key,(char*)value);
        g_variant_builder_add(&b,"{sv}","Applied",g_variant_builder_end(&applied_modes));
        guint pending=netns_pending_count(a->enabled,applied);
        g_variant_builder_add(&b,"{sv}","PendingCount",g_variant_new_uint32(pending));
        g_variant_builder_add(&b,"{sv}","VpnSettings",g_variant_new("(sb@as)",a->policy.vpn_iface,
            a->vpn_choices!=NULL,a->vpn_choices ? a->vpn_choices:g_variant_new_strv(NULL,0)));
        g_variant_builder_add(&b,"{sv}","VpnInterface",g_variant_new_string(a->policy.vpn_iface));
        g_variant_builder_add(&b,"{sv}","VpnKnown",g_variant_new_boolean(a->vpn_known));
        g_variant_builder_add(&b,"{sv}","VpnAvailable",g_variant_new_boolean(a->vpn_available));
        g_variant_builder_add(&b,"{sv}","Exit4",exit_probe_variant(&a->exits[0],g_get_monotonic_time()));
        g_variant_builder_add(&b,"{sv}","Exit6",exit_probe_variant(&a->exits[1],g_get_monotonic_time()));
        if (a->routes) g_variant_builder_add(&b,"{sv}","Routes",a->routes);
        g_variant_builder_add(&b,"{sv}","RoutesAt",g_variant_new_int64(a->routes_at));
        g_variant_builder_add(&b,"{sv}","WiredShares",shares_to_variant(a->shares,TRUE));
        g_variant_builder_add(&b,"{sv}","WiredAt",g_variant_new_int64(a->shares_at));
        g_variant_builder_add(&b,"{sv}","Shares",shares_to_variant(a->shares,FALSE));
        g_variant_builder_add(&b,"{sv}","SharesAt",g_variant_new_int64(a->shares_at));
        g_variant_builder_add(&b,"{sv}","UplinkSettings",network_uplink_settings(a->nm,a->preferred,a->policy.vpn_iface));
        g_variant_builder_add(&b,"{sv}","Uplink",g_variant_new_string(u ? u->iface : ""));
        g_variant_builder_add(&b,"{sv}","IPv6",g_variant_new_boolean(FALSE));
        g_variant_builder_add(&b,"{sv}","Busy",g_variant_new_boolean(a->busy && (!a->maintenance || a->queued)));
        g_variant_builder_add(&b,"{sv}","Maintenance",g_variant_new_boolean(a->maintenance));
        g_autofree char *pending_message=pending ? g_strdup_printf("%u 台设备的已保存模式待应用；等待有效 IPv4 地址或网络恢复",pending):NULL;
        g_autofree char *message=pending_message ? g_strdup_printf("%s%s%s",
            a->message_problem && a->message ? a->message:"",a->message_problem && a->message ? "\n":"",pending_message):
            g_strdup(a->message ?: (error ? error->message:""));
        g_variant_builder_add(&b,"{sv}","Message",g_variant_new_string(message));
        if (a->last_request && a->logged_state_request!=a->last_request) {
            g_message("request=%" G_GUINT64_FORMAT " phase=state-reply caller=%s configured_count=%u busy=%d generation=%" G_GUINT64_FORMAT " routes_age_ms=%" G_GINT64_FORMAT,a->last_request,sender,g_hash_table_size(a->enabled),a->busy,a->route_generation,a->routes_at ? (g_get_monotonic_time()-a->routes_at)/1000:-1);
            a->logged_state_request=a->last_request;
        }
        g_dbus_method_invocation_return_value(inv,g_variant_new("(a{sv})",&b));
        uplink_free(u); g_clear_error(&error); return;
    }
    if (a->busy && a->maintenance && !a->queued && !a->quitting) {
        a->queued=g_object_ref(inv); emit(a); return;
    }
    guint64 request=++a->request_seq; a->last_request=request;
    g_message("request=%" G_GUINT64_FORMAT " phase=received caller=%s method=%s",request,sender,name);
    if (a->busy || a->quitting) {
        g_message("request=%" G_GUINT64_FORMAT " phase=rejected reason=busy-or-stopping",request);
        g_dbus_method_invocation_return_error(inv,G_IO_ERROR,G_IO_ERROR_BUSY,"正在处理其他操作，请稍后重试"); return;
    }
    Operation *o=g_new0(Operation,1); o->app=a; o->invocation=g_object_ref(inv); o->id=request;
    o->vpn_setting=g_str_equal(name,"SetVpnInterface");
    if (o->vpn_setting || g_str_equal(name,"SetUplink")) {
        const char *iface;
        g_variant_get(params,"(&s)",&iface);
        if ((o->vpn_setting || *iface) && !valid_iface(iface)) {
            g_dbus_method_invocation_return_error(inv,G_IO_ERROR,G_IO_ERROR_INVALID_ARGUMENT,"接口名称无效");
            operation_free(o); return;
        }
        o->requested_iface=g_strdup(iface);
    } else if (g_str_equal(name,"SetServiceEnabled")) {
        const char *profile,*service;
        g_variant_get(params,"(&s&sb)",&profile,&service,&o->enable);
        if ((strcmp(profile,"usb") && strcmp(profile,"default")) || !*service || strlen(service)>256) {
            g_dbus_method_invocation_return_error(inv,G_IO_ERROR,G_IO_ERROR_INVALID_ARGUMENT,"共享类型或服务名称无效");
            operation_free(o); return;
        }
        o->profile=g_strdup(profile); o->service=g_strdup(service);
    } else {
        const char *iface,*mac;
        o->forget=g_str_equal(name,"ForgetOfflineDevice");
        if (o->forget) g_variant_get(params,"(&s&s)",&iface,&mac);
        else g_variant_get(params,"(&s&sb)",&iface,&mac,&o->enable);
        if (!valid_iface(iface) || !valid_mac(mac)) {
            g_dbus_method_invocation_return_error(inv,G_IO_ERROR,G_IO_ERROR_INVALID_ARGUMENT,"接口名称或 MAC 地址不合法");
            operation_free(o); return;
        }
        o->iface=g_strdup(iface); o->mac=g_ascii_strdown(mac,-1);
        o->key=g_strdup_printf("%s/%s",o->iface,o->mac);
        g_message("request=%" G_GUINT64_FORMAT " phase=requested iface=%s mac=%s mode=%s",request,iface,mac,
                  o->forget ? "forget":(o->enable ? "direct":"vpn"));
    }
    a->busy=TRUE;
    if (authorization_cache_contains(a->authorizations,sender)) {
        g_message("request=%" G_GUINT64_FORMAT " phase=authorization source=connection-cache caller=%s authorized=1",request,sender);
        apply_authorized(o); return;
    }
    if (!authorization_cache_track(a->authorizations,sender)) {
        g_dbus_method_invocation_return_error(inv,G_IO_ERROR,G_IO_ERROR_CLOSED,"无法确认界面连接，请重新打开界面");
        reject_operation(o); return;
    }
    PolkitSubject *subject=polkit_system_bus_name_new(sender);
    polkit_authority_check_authorization(a->authority,subject,NMCTL_ACTION,NULL,
        POLKIT_CHECK_AUTHORIZATION_FLAGS_ALLOW_USER_INTERACTION,NULL,authorized,o);
    g_object_unref(subject); emit(a);
}
static gboolean reconcile(gpointer data) {
    App *a=data; if (a->busy || a->quitting) return G_SOURCE_CONTINUE;
    if (!g_hash_table_size(a->enabled) && !a->policy.owned) return G_SOURCE_CONTINUE;
    Uplink *u=network_uplink(a->nm,a->preferred,a->policy.vpn_iface,NULL);
    if (!u) return G_SOURCE_CONTINUE; /* Existing guards remain in force. */
    Operation *o=g_new0(Operation,1); o->app=a; o->uplink=u;
    o->next=copy_keys(a->enabled); o->restore_shares=network_shares(a->nm); start(o);
    return G_SOURCE_CONTINUE;
}
static gboolean stop(gpointer data) {
    App *a=data; a->quitting=TRUE;
    if (a->queued) {
        g_dbus_method_invocation_return_error(a->queued,G_IO_ERROR,G_IO_ERROR_CLOSED,"服务正在停止");
        g_clear_object(&a->queued);
    }
    if (!a->busy && !a->monitoring && !a->probing) g_main_loop_quit(a->loop);
    return G_SOURCE_CONTINUE;
}
static void bus_closed(GDBusConnection *bus,gboolean remote,GError *error,gpointer data) {
    (void)bus; (void)remote; (void)error; stop(data);
}
static int probe(const char *iface,gboolean wired) {
    GError *error=NULL; GPtrArray *clients=wired ? wired_read(iface,&error):stations_read(iface,&error);
    if (!clients) { g_printerr("%s\n",error->message); g_error_free(error); return 1; }
    if (!wired) { clients_add_neighbors(iface,clients); clients_add_names(clients); }
    clients_add_mdns(clients);
    clients_add_identity(clients);
    for (guint i=0;i<clients->len;i++) {
        Client *c=clients->pdata[i];
        g_autofree char *display_name=device_display_name(c->name);
        if (wired) { g_print("%s  %s  [%s]  %s  vendor=%s  type=%s\n",display_name,c->addresses ?: "IP unknown",c->mac,client_state_label(c),c->vendor ?: "未知",device_kind_label(c->device_kind)); continue; }
        g_print("%s  %s  [%s]  vendor=%s  type=%s  signal=%d dBm  rx=%" G_GUINT64_FORMAT "  tx=%" G_GUINT64_FORMAT "  connected=%us\n",display_name,c->addresses ?: "IP unknown",c->mac,c->vendor ?: "未知",device_kind_label(c->device_kind),c->signal,c->rx,c->tx,c->connected);
    }
    g_print("%u clients\n",clients->len); g_ptr_array_unref(clients); return 0;
}
int main(int argc,char **argv) {
    /* Initialize before GLib caches the terminal character encoding. */
    setlocale(LC_ALL, "");
    gboolean cleanup=FALSE,probe_exit=FALSE; char *probe_iface=NULL,*probe_wired=NULL,*uplink=NULL;
    g_autofree char *vpn_iface=NULL,*vpn_dns=NULL,*direct_dns=NULL,*direct_server=NULL;
    GOptionEntry options[]={
        {"cleanup",0,0,G_OPTION_ARG_NONE,&cleanup,"清理本服务拥有的规则",NULL},
        {"probe",0,0,G_OPTION_ARG_STRING,&probe_iface,"直接查询无线客户端（无需 root）","IFACE"},
        {"probe-wired",0,0,G_OPTION_ARG_STRING,&probe_wired,"查询有线共享接口的邻居及租约（无需 root）","IFACE"},
        {"probe-exit",0,0,G_OPTION_ARG_NONE,&probe_exit,"只读验证 VPN 的 IPv4/IPv6 出口，不修改路由",NULL},
        {"uplink",0,0,G_OPTION_ARG_STRING,&uplink,"指定首次在设置页更改前使用的物理出口网卡","IFACE"},
        {"vpn-interface",0,0,G_OPTION_ARG_STRING,&vpn_iface,"VPN 出口接口","IFACE"},
        {"vpn-dns",0,0,G_OPTION_ARG_STRING,&vpn_dns,"VPN DNS IPv4 地址","IP"},
        {"direct-dns",0,0,G_OPTION_ARG_STRING,&direct_dns,"直连 DNS（默认取物理出口 DNS）","IP"},
        {"direct-server",0,0,G_OPTION_ARG_STRING,&direct_server,"两种模式始终直连的 IPv4 地址","IP"},
        {NULL}
    };
    g_autoptr(GOptionContext) context=g_option_context_new("— nmctl 热点路由服务");
    g_option_context_add_main_entries(context,options,NULL); GError *error=NULL;
    if (!g_option_context_parse(context,&argc,&argv,&error)) goto failed;
    if (probe_iface || probe_wired) { int rc=probe(probe_wired ?: probe_iface,probe_wired!=NULL); g_free(probe_iface); g_free(probe_wired); g_free(uplink); return rc; }
    if (!vpn_iface && probe_exit) {
        vpn_iface=interface_preference_load(VPN_PATH,"VPN","wg0-mullvad",&error);
        if (!vpn_iface) goto failed;
    }
    if (!vpn_iface) vpn_iface=g_strdup("wg0-mullvad");
    if (!vpn_dns) vpn_dns=g_strdup("10.64.0.1");
    if (!direct_server) direct_server=g_strdup("8.155.139.254");
    if (probe_exit) {
        if (curl_global_init(CURL_GLOBAL_DEFAULT)!=CURLE_OK) return 1;
        ExitProbe p={0}; gboolean ok=FALSE;
        for (int family=4;family<=6;family+=2) {
            exit_probe_run(&p,vpn_iface,vpn_dns,family); ok|=p.ok;
            g_print("IPv%d: %s %s — %s\n",family,p.ok ? "verified":"unknown",p.ip ?: "",p.detail ?: "");
        }
        exit_probe_clear(&p); curl_global_cleanup(); g_free(uplink); return ok ? 0:1;
    }
    if (geteuid()!=0) { g_printerr("nmctl-daemon 必须由系统服务运行；只读查询可使用 --probe IFACE\n"); return 1; }
    if (uplink && !valid_iface(uplink)) { g_printerr("无效的出口网卡名称\n"); return 1; }
    if (g_mkdir_with_parents("/run/nmctl",0700)<0) { g_printerr("无法创建 /run/nmctl\n"); return 1; }
    int lock=open("/run/nmctl/lock",O_CREAT|O_RDWR|O_CLOEXEC|O_NOFOLLOW,0600);
    if (lock<0 || flock(lock,LOCK_EX|LOCK_NB)<0) { g_printerr("另一个 nmctl-daemon 正在运行\n"); return 1; }
    if (!diagnostics_init("/run/nmctl/daemon.log",2*1024*1024,&error) ||
        !diagnostics_redirect_stdio(&error)) goto failed;
    App a={.policy={.runner=policy_run,.journal="/run/nmctl/owned",.vpn_iface=vpn_iface,.vpn_dns=vpn_dns,.direct_dns=direct_dns,.direct_server=direct_server},
        .accounting={.runner=policy_run,.journal="/run/nmctl/accounting-owned"}};
    a.observer=observer_new(policy_run,NULL,"/run/nmctl/observe-owned");
    gboolean recovered=netns_cleanup(&error);
    if (recovered) recovered=policy_recover(&a.policy,&error);
    GError *observation_error=NULL;
    if (!observer_cleanup(a.observer,&observation_error)) {
        if (error) { g_prefix_error(&error,"监测清理失败 (%s)；",observation_error->message); g_error_free(observation_error); }
        else error=observation_error;
        recovered=FALSE;
    }
    GError *accounting_error=NULL;
    if (!accounting_recover(&a.accounting,&accounting_error)) {
        if (error) { g_prefix_error(&error,"统计清理失败 (%s)；",accounting_error->message); g_error_free(accounting_error); }
        else error=accounting_error;
        recovered=FALSE;
    }
    if (!recovered) goto failed;
    if (cleanup) { observer_free(a.observer); close(lock); g_free(uplink); return 0; }
    if (curl_global_init(CURL_GLOBAL_DEFAULT)!=CURLE_OK) { g_printerr("无法初始化出口探测\n"); return 1; }
    a.preferred=interface_preference_load(UPLINK_PATH,"Uplink",uplink,&error);
    g_free(uplink);
    if (!a.preferred) goto failed;
    a.saved_vpn=interface_preference_load(VPN_PATH,"VPN",NULL,&error);
    if (!a.saved_vpn) goto failed;
    if (*a.saved_vpn) {
        a.policy.vpn_iface=a.saved_vpn;
        a.policy.require_wireguard=TRUE;
    }
    a.nm=nm_client_new(NULL,&error); if (!a.nm) goto failed;
    a.authority=polkit_authority_get_sync(NULL,&error); if (!a.authority) goto failed;
    a.bus=g_bus_get_sync(G_BUS_TYPE_SYSTEM,NULL,&error); if (!a.bus) goto failed;
    a.authorizations=authorization_cache_new(a.bus);
    g_dbus_connection_set_exit_on_close(a.bus,FALSE);
    g_signal_connect(a.bus,"closed",G_CALLBACK(bus_closed),&a);
    GDBusNodeInfo *info=g_dbus_node_info_new_for_xml(xml,&error); if (!info) goto failed;
    static const GDBusInterfaceVTable vtable={.method_call=method};
    guint registration=g_dbus_connection_register_object(a.bus,NMCTL_PATH,info->interfaces[0],&vtable,&a,NULL,&error);
    if (!registration) goto failed;
    GVariant *reply=g_dbus_connection_call_sync(a.bus,"org.freedesktop.DBus","/org/freedesktop/DBus","org.freedesktop.DBus","RequestName",g_variant_new("(su)",NMCTL_BUS,4u),G_VARIANT_TYPE("(u)"),G_DBUS_CALL_FLAGS_NONE,5000,NULL,&error);
    if (!reply) goto failed;
    guint result; g_variant_get(reply,"(u)",&result); g_variant_unref(reply);
    if (result!=1) { g_printerr("D-Bus 服务名称已被占用\n"); return 1; }
    a.enabled=selections_load(SELECTIONS_PATH,&error);
    if (!a.enabled) goto failed;
    {
        g_autoptr(GError) settings_error=NULL;
        if (!netns_service_settings(NULL,NULL,FALSE,&settings_error))
            g_warning("无法读取分流服务设置：%s",settings_error->message);
    }
    a.loop=g_main_loop_new(NULL,FALSE);
    guint timer=g_timeout_add_seconds(10,reconcile,&a);
    reconcile(&a);
    guint monitor_timer=g_timeout_add_seconds(2,monitor_tick,&a); monitor_tick(&a);
    guint sigterm=g_unix_signal_add(SIGTERM,stop,&a),sigint=g_unix_signal_add(SIGINT,stop,&a);
    g_message("nmctl-daemon ready diagnostics=1 authorization=connection-cache backend=per-device-netns evidence=nflog exit_probe=bound-https pid=%ld uid=%ld uplink=%s vpn_iface=%s vpn_dns=%s",(long)getpid(),(long)geteuid(),*a.preferred ? a.preferred:"auto",a.policy.vpn_iface,a.policy.vpn_dns); g_main_loop_run(a.loop);
    g_source_remove(timer); g_source_remove(monitor_timer); g_source_remove(sigterm); g_source_remove(sigint);
    gboolean clean=netns_cleanup(&error);
    if (!clean) { g_printerr("清理失败：%s\n",error->message); g_clear_error(&error); }
    if (!accounting_cleanup(&a.accounting,&error)) { clean=FALSE; g_printerr("流量计数清理失败：%s\n",error->message); g_clear_error(&error); }
    if (!observer_cleanup(a.observer,&error)) { clean=FALSE; g_printerr("监测清理失败：%s\n",error->message); g_clear_error(&error); }
    observer_free(a.observer); exit_probe_clear(&a.exits[0]); exit_probe_clear(&a.exits[1]); curl_global_cleanup();
    accounting_clear(&a.accounting); g_clear_pointer(&a.shares,g_ptr_array_unref); g_clear_pointer(&a.routes,g_variant_unref);
    g_dbus_connection_unregister_object(a.bus,registration); g_dbus_node_info_unref(info);
    g_hash_table_unref(a.enabled); g_main_loop_unref(a.loop);
    authorization_cache_free(a.authorizations);
    g_object_unref(a.nm); g_object_unref(a.authority); g_object_unref(a.bus);
    g_clear_pointer(&a.vpn_choices,g_variant_unref); g_free(a.saved_vpn);
    g_free(a.preferred); g_free(a.message); g_free(a.last_route_summary); close(lock); return clean ? 0:1;
failed:
    g_printerr("%s\n",error ? error->message : "启动失败"); g_clear_error(&error); return 1;
}
