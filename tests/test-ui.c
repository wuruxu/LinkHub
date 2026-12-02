#define main nmctl_application_main
#include "../src/gtk.c"
#undef main
#include <math.h>
static gboolean have_display;
static void spin(guint milliseconds) {
    gint64 until=g_get_monotonic_time()+milliseconds*1000;
    while (g_get_monotonic_time()<until) { while (g_main_context_iteration(NULL,FALSE)); g_usleep(1000); }
}
static void check_uplink_choice(const char *state,guint index,const char *id,const char *title) {
    g_autoptr(GVariant) settings=g_variant_ref_sink(g_variant_new_parsed(state));
    g_autoptr(GtkStringList) labels=gtk_string_list_new(NULL);
    g_autoptr(GPtrArray) ids=g_ptr_array_new_with_free_func(g_free);
    g_assert_cmpuint(uplink_options(settings,labels,ids),==,index);
    g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(labels)),==,ids->len);
    g_assert_cmpstr(ids->pdata[index],==,id);
    g_assert_cmpstr(gtk_string_list_get_string(labels,index),==,title);
}
static void uplink_choices(void) {
    check_uplink_choice("('','eth0',[('eth0','ethernet')])",0,"","自动选择（当前：eth0）");
    check_uplink_choice("('','',@a(ss) [])",0,"","自动选择（暂无可用出口）");
    check_uplink_choice("('wlan0','eth0',[('eth0','ethernet'),('wlan0','wifi')])",2,"wlan0","Wi-Fi · wlan0");
    check_uplink_choice("('wlan0','eth0',[('eth0','ethernet')])",2,"wlan0","wlan0（接口不可用）");
}
static void vpn_choices(void) {
    const char *states[]={"('wg1',true,['wg0','wg1'])","('wg1',true,['wg0'])","('wg1',false,@as [])"};
    const char *titles[]={"wg1","wg1（接口不可用）","wg1（状态未知）"};
    for (guint i=0;i<G_N_ELEMENTS(states);i++) {
        g_autoptr(GVariant) state=g_variant_ref_sink(g_variant_new_parsed(states[i]));
        g_autoptr(GtkStringList) labels=gtk_string_list_new(NULL);
        g_autoptr(GPtrArray) ids=g_ptr_array_new_with_free_func(g_free);
        guint selected=vpn_options(state,labels,ids);
        g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(labels)),==,ids->len);
        g_assert_cmpstr(ids->pdata[selected],==,"wg1");
        g_assert_cmpstr(gtk_string_list_get_string(labels,selected),==,titles[i]);
    }
}
static void settings(void) {
    if (!have_display) { g_test_skip("requires a graphical display"); return; }
    GtkWidget *window=gtk_window_new();
    Ui u={.daemon_available=TRUE};
    GtkWidget *button=settings_button(&u);
    gtk_window_set_child(GTK_WINDOW(window),button);
    gtk_window_present(GTK_WINDOW(window)); spin(50);
    gtk_menu_button_popup(GTK_MENU_BUTTON(button)); spin(50);
    GtkPopover *popover=gtk_menu_button_get_popover(GTK_MENU_BUTTON(button));
    g_assert_true(gtk_widget_get_mapped(GTK_WIDGET(popover)));
    GVariantBuilder state; g_variant_builder_init(&state,G_VARIANT_TYPE_VARDICT);
    g_variant_builder_add(&state,"{sv}","VpnSettings",g_variant_new_parsed("('wg0',true,['wg0'])"));
    g_variant_builder_add(&state,"{sv}","UplinkSettings",g_variant_new_parsed("('','eth0',[('eth0','ethernet')])"));
    g_variant_builder_add(&state,"{sv}","ServiceSettings",
        g_variant_new_parsed("[('usb','Google',false,uint32 1,uint32 1,uint32 2)]"));
    g_variant_builder_add(&state,"{sv}","CanForgetOffline",g_variant_new_boolean(TRUE));
    g_variant_builder_add(&state,"{sv}","OfflineDevices",
        g_variant_new_parsed("[('usb0','02:00:00:00:00:01','vpn')]"));
    g_autoptr(GVariant) dict=g_variant_ref_sink(g_variant_builder_end(&state));
    settings_update(&u,dict);
    spin(100);
    GtkWidget *content=gtk_popover_get_child(popover);
    int natural_width;
    gtk_widget_measure(gtk_widget_get_first_child(content),GTK_ORIENTATION_HORIZONTAL,-1,NULL,&natural_width,NULL,NULL);
    int expected_width=(MAX(natural_width,310)*116+99)/100;
    int requested_width;
    gtk_widget_get_size_request(content,&requested_width,NULL);
    g_assert_cmpint(requested_width,==,expected_width);
    g_assert_cmpint(gtk_widget_get_width(content),>=,expected_width);
    g_assert_false(gtk_widget_get_visible(u.settings_message));
    GtkWidget *uplink_row=gtk_widget_get_first_child(u.settings_list);
    g_assert_true(GTK_IS_BOX(uplink_row));
    g_assert_cmpint(gtk_orientable_get_orientation(GTK_ORIENTABLE(uplink_row)),==,GTK_ORIENTATION_HORIZONTAL);
    g_assert_cmpint(gtk_box_get_spacing(GTK_BOX(uplink_row)),==,12);
    GtkWidget *caption=gtk_widget_get_first_child(uplink_row);
    GtkWidget *icon=gtk_widget_get_first_child(caption);
    g_assert_cmpint(gtk_box_get_spacing(GTK_BOX(caption)),==,8);
    g_assert_cmpstr(gtk_image_get_icon_name(GTK_IMAGE(icon)),==,"network-transmit-receive-symbolic");
    g_assert_cmpint(gtk_image_get_pixel_size(GTK_IMAGE(icon)),==,16);
    GtkWidget *heading=gtk_widget_get_next_sibling(icon);
    g_assert_cmpstr(gtk_label_get_text(GTK_LABEL(heading)),==,"物理出口");
    GtkWidget *picker=gtk_widget_get_next_sibling(caption);
    g_assert_true(GTK_IS_DROP_DOWN(picker));
    g_assert_cmpuint(gtk_drop_down_get_selected(GTK_DROP_DOWN(picker)),==,0);
    GtkWidget *vpn_row=gtk_widget_get_next_sibling(uplink_row);
    GtkWidget *vpn_caption=gtk_widget_get_first_child(vpn_row);
    GtkWidget *vpn_icon=gtk_widget_get_first_child(vpn_caption);
    g_assert_cmpstr(gtk_image_get_icon_name(GTK_IMAGE(vpn_icon)),==,"network-vpn-symbolic");
    g_assert_cmpint(gtk_image_get_pixel_size(GTK_IMAGE(vpn_icon)),==,16);
    GtkWidget *vpn_title=gtk_widget_get_next_sibling(vpn_icon);
    GtkWidget *vpn_picker=gtk_widget_get_next_sibling(vpn_caption);
    g_assert_cmpstr(gtk_label_get_text(GTK_LABEL(vpn_title)),==,"VPN 接口");
    g_assert_true(GTK_IS_DROP_DOWN(vpn_picker));
    g_assert_cmpint(gtk_box_get_spacing(GTK_BOX(vpn_row)),==,12);
    g_assert_cmpint(gtk_widget_get_margin_end(vpn_picker),==,gtk_widget_get_margin_end(picker));
    GtkWidget *group=gtk_widget_get_next_sibling(gtk_widget_get_next_sibling(vpn_row));
    GtkWidget *row=gtk_widget_get_next_sibling(group);
    GtkWidget *toggle=gtk_widget_get_last_child(row);
    g_assert_true(GTK_IS_SWITCH(toggle));
    g_assert_cmpint(gtk_widget_get_margin_end(toggle),==,8);
    g_assert_cmpint(gtk_widget_get_margin_end(picker),==,gtk_widget_get_margin_end(toggle));
    g_assert_false(gtk_switch_get_active(GTK_SWITCH(toggle)));
    g_assert_nonnull(strstr(gtk_label_get_text(GTK_LABEL(gtk_widget_get_first_child(row))),"1 台待确认"));
    g_assert_null(gtk_widget_get_next_sibling(row));
    settings_update(&u,dict);
    g_assert_true(uplink_row==gtk_widget_get_first_child(u.settings_list));
    u.daemon_available=FALSE;
    settings_update(&u,NULL);
    g_assert_false(gtk_widget_get_sensitive(u.settings_list));
    g_assert_null(u.services);
    gtk_menu_button_popdown(GTK_MENU_BUTTON(button));
    gtk_window_destroy(GTK_WINDOW(window));
}
static void incremental(void) {
    if (!have_display) { g_test_skip("requires a graphical display"); return; }
    Ui u={.demo=TRUE};
    u.device_views=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,device_view_free);
    u.group_views=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,group_view_free);
    u.collapsed_shares=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,NULL);
    u.logged_rows=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,g_free);
    u.routes=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,(GDestroyNotify)g_variant_unref);
    u.vpn=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,NULL);
    u.enabled=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,NULL);
    u.applied=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,g_free);
    u.samples=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,g_free);
    u.application=gtk_application_new("org.nmctl.UiTest",G_APPLICATION_NON_UNIQUE);
    g_assert_true(g_application_register(G_APPLICATION(u.application),NULL,NULL));
    activate(u.application,&u); g_source_remove(u.timer);
    /* Keep the compact device list scrollable for the existing regression. */
    gtk_window_set_default_size(GTK_WINDOW(u.window),900,450); spin(200);
    g_autoptr(GPtrArray) shares=demo_hotspots();
    GroupView *group=g_hash_table_lookup(u.group_views,"wlp3s0");
    GroupView *wired=g_hash_table_lookup(u.group_views,"enx00e04c0b4440");
    DeviceView *device=g_hash_table_lookup(u.device_views,"wlp3s0/68:3e:26:9d:c5:b5");
    GtkWidget *original=device->row,*button=wired->button;
    g_assert_false(gtk_list_box_row_get_activatable(GTK_LIST_BOX_ROW(wired->row)));
    g_assert_false(gtk_list_box_row_get_selectable(GTK_LIST_BOX_ROW(wired->row)));
    g_assert_false(gtk_widget_get_focusable(wired->row));
    g_assert_true(gtk_widget_grab_focus(button)); spin(50);
    GtkAdjustment *adjust=gtk_scrolled_window_get_vadjustment(GTK_SCROLLED_WINDOW(u.scroll));
    double middle=(gtk_adjustment_get_upper(adjust)-gtk_adjustment_get_page_size(adjust))/2;
    g_assert_cmpfloat(middle,>,50); gtk_adjustment_set_value(adjust,middle);
    for (int i=0;i<4;i++) { render(&u,shares); spin(50); }
    g_assert_true(original==((DeviceView*)g_hash_table_lookup(u.device_views,"wlp3s0/68:3e:26:9d:c5:b5"))->row);
    g_assert_true(gtk_window_get_focus(GTK_WINDOW(u.window))==button);
    g_assert_cmpfloat(fabs(gtk_adjustment_get_value(adjust)-middle),<,1);
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(group->button),FALSE); spin(50);
    render(&u,shares); spin(50); g_assert_false(gtk_widget_get_visible(group->body));
    g_assert_true(gtk_widget_get_visible(wired->body));
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(group->button),TRUE);
    SharedNetwork *wifi=shares->pdata[0]; Client *c=wifi->clients->pdata[0];
    g_free(c->name); c->name=g_strdup("renamed-phone"); render(&u,shares); spin(50);
    g_assert_cmpstr(gtk_label_get_text(GTK_LABEL(device->name)),==,"renamed-phone");
    g_ptr_array_remove_index(wifi->clients,2); render(&u,shares); spin(50);
    g_assert_false(g_hash_table_contains(u.device_views,"wlp3s0/a2:d3:a9:8d:ef:ef"));
    g_assert_true(device->row==original);
    g_assert_cmpuint(g_hash_table_size(u.device_views),==,4);
    /* Lease-only Wi-Fi clients remain visible but cannot switch; a saved
     * selection is pending until the daemon reports that mode as applied. */
    u.demo=FALSE; u.daemon_available=TRUE; u.applied_known=TRUE; u.routes_at=0;
    u.proxy=g_object_new(G_TYPE_DBUS_PROXY,NULL);
    const char *key="wlp3s0/68:3e:26:9d:c5:b5";
    g_hash_table_add(u.enabled,g_strdup(key));
    g_clear_pointer(&c->neighbor_addresses,g_free);
    render(&u,shares); spin(50);
    g_assert_nonnull(strstr(gtk_label_get_text(GTK_LABEL(device->configured)),"待应用"));
    g_assert_nonnull(strstr(gtk_label_get_text(GTK_LABEL(device->details)),"等待设备地址"));
    for (guint i=0;i<2;i++) g_assert_false(gtk_widget_get_sensitive(device->buttons[i]));
    client_add_address(c,"fe80::1234",TRUE); render(&u,shares); spin(50);
    for (guint i=0;i<2;i++) g_assert_false(gtk_widget_get_sensitive(device->buttons[i]));
    client_add_address(c,"10.42.0.20",TRUE); render(&u,shares); spin(50);
    for (guint i=0;i<2;i++) g_assert_true(gtk_widget_get_sensitive(device->buttons[i]));
    g_assert_nonnull(strstr(gtk_label_get_text(GTK_LABEL(device->configured)),"待应用"));
    g_hash_table_insert(u.applied,g_strdup(key),g_strdup("direct")); render(&u,shares); spin(50);
    g_assert_cmpstr(gtk_label_get_text(GTK_LABEL(device->configured)),==,"LinkHub：直连");
    g_assert_false(gtk_widget_get_visible(device->forget));
    GVariantBuilder state; g_variant_builder_init(&state,G_VARIANT_TYPE_VARDICT);
    g_variant_builder_add(&state,"{sv}","CanForgetOffline",g_variant_new_boolean(TRUE));
    g_variant_builder_add(&state,"{sv}","OfflineDevices",g_variant_new_parsed(
        "[('wlp3s0','68:3e:26:9d:c5:b5','direct'),('enx00e04c0b4440','02:11:22:33:44:66','vpn')]"));
    g_autoptr(GVariant) offline_state=g_variant_ref_sink(g_variant_builder_end(&state));
    read_offline_devices(&u,offline_state);
    Client *saved=g_ptr_array_steal_index(wifi->clients,0);
    render(&u,shares);
    DeviceView *lease=g_hash_table_lookup(u.device_views,"enx00e04c0b4440/02:11:22:33:44:66");
    DeviceView *inactive[]={device,lease};
    for (guint i=0;i<G_N_ELEMENTS(inactive);i++) {
        DeviceView *v=inactive[i];
        g_assert_true(gtk_widget_get_visible(v->forget));
        g_assert_true(gtk_widget_get_sensitive(v->forget));
        g_assert_true(gtk_widget_get_last_child(v->actions)==v->forget);
        for (guint j=0;j<2;j++) g_assert_false(gtk_widget_get_visible(v->buttons[j]));
    }
    g_ptr_array_add(wifi->clients,saved);
    render(&u,shares);
    g_assert_true(original==device->row);
    g_assert_false(gtk_widget_get_visible(device->forget));
    for (guint i=0;i<2;i++) g_assert_true(gtk_widget_get_visible(device->buttons[i]));
    read_offline_devices(&u,NULL);
    u.daemon_available=FALSE; render(&u,shares); spin(50);
    g_assert_nonnull(strstr(gtk_label_get_text(GTK_LABEL(device->configured)),"应用状态未知"));
    g_clear_object(&u.proxy);
    g_hash_table_remove_all(u.enabled); g_hash_table_remove_all(u.vpn);
    g_ptr_array_set_size(shares,0); render(&u,shares); spin(50);
    g_assert_cmpuint(g_hash_table_size(u.device_views),==,0);
    g_assert_cmpuint(g_hash_table_size(u.group_views),==,0);
    g_assert_true(gtk_widget_get_visible(u.empty_state));
    gtk_window_destroy(GTK_WINDOW(u.window));
    g_hash_table_unref(u.device_views); g_hash_table_unref(u.group_views);
    g_hash_table_unref(u.collapsed_shares); g_hash_table_unref(u.logged_rows);
    g_hash_table_unref(u.routes); g_hash_table_unref(u.vpn); g_hash_table_unref(u.enabled); g_hash_table_unref(u.samples); g_hash_table_unref(u.applied);
    g_clear_pointer(&u.vpn_settings,g_variant_unref);
    g_clear_pointer(&u.uplink_settings,g_variant_unref); g_clear_pointer(&u.services,g_variant_unref); g_object_unref(u.application); g_free(u.last_state_log); g_free(u.daemon_message);
}
int main(int argc,char **argv) {
    setlocale(LC_ALL,""); g_test_init(&argc,&argv,NULL);
    have_display=gtk_init_check();
    /* User themes can emit warnings unrelated to this UI regression test. */
    g_log_set_always_fatal(G_LOG_FATAL_MASK|G_LOG_LEVEL_CRITICAL);
    g_test_add_func("/ui/incremental-refresh",incremental);
    g_test_add_func("/ui/settings",settings);
    g_test_add_func("/ui/vpn-choices",vpn_choices);
    g_test_add_func("/ui/uplink-choices",uplink_choices);
    return g_test_run();
}
