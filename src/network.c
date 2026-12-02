#include "nmctl.h"
#include <arpa/inet.h>
#include <string.h>

gboolean network_is_shared_kind(NMDeviceType type,gboolean active,gboolean software,NM80211Mode mode,const char *method) {
    return active && !software && !g_strcmp0(method,NM_SETTING_IP4_CONFIG_METHOD_SHARED) &&
        (type==NM_DEVICE_TYPE_ETHERNET || (type==NM_DEVICE_TYPE_WIFI && mode==NM_802_11_MODE_AP));
}
gboolean network_device_is_shared(NMDevice *device) {
    if (!device) return FALSE;
    NMActiveConnection *ac=nm_device_get_active_connection(device);
    NMRemoteConnection *connection=ac ? nm_active_connection_get_connection(ac) : NULL;
    NMSettingIPConfig *ip4=connection ? nm_connection_get_setting_ip4_config(NM_CONNECTION(connection)) : NULL;
    return network_is_shared_kind(nm_device_get_device_type(device),nm_device_get_state(device)==NM_DEVICE_STATE_ACTIVATED,
        nm_device_is_software(device),NM_IS_DEVICE_WIFI(device) ? nm_device_wifi_get_mode(NM_DEVICE_WIFI(device)):NM_802_11_MODE_UNKNOWN,
        ip4 ? nm_setting_ip_config_get_method(ip4):NULL);
}

GPtrArray *network_shares(NMClient *nm) {
    GPtrArray *result=g_ptr_array_new_with_free_func((GDestroyNotify)share_free);
    const GPtrArray *devices=nm_client_get_devices(nm);
    for (guint i=0;i<devices->len;i++) {
        NMDevice *d=devices->pdata[i];
        if (!network_device_is_shared(d)) continue;
        SharedNetwork *h=g_new0(SharedNetwork,1); h->wired=NM_IS_DEVICE_ETHERNET(d); h->iface=g_strdup(nm_device_get_iface(d));
        NMActiveConnection *ac=nm_device_get_active_connection(d);
        NMRemoteConnection *connection=ac ? nm_active_connection_get_connection(ac) : NULL;
        NMSettingWireless *setting=connection ? nm_connection_get_setting_wireless(NM_CONNECTION(connection)) : NULL;
        GBytes *ssid=setting ? nm_setting_wireless_get_ssid(setting) : NULL;
        if (ssid) {
            gsize len; const guint8 *bytes=g_bytes_get_data(ssid,&len);
            h->name=nm_utils_ssid_to_utf8(bytes,len);
        }
        if (!h->name) h->name=g_strdup(ac ? nm_active_connection_get_id(ac) : h->iface);
        g_ptr_array_add(result,h);
    }
    return result;
}
static gboolean gateway_valid(const char *s,int family) {
    guint8 bytes[16]; return s && inet_pton(family,s,bytes)==1;
}
static void add_prefixes(GPtrArray *out,NMIPConfig *config,const char *iface) {
    if (!config || !valid_iface(iface)) return;
    GPtrArray *addresses=nm_ip_config_get_addresses(config);
    for (guint i=0;i<addresses->len;i++) {
        NMIPAddress *a=addresses->pdata[i];
        g_autofree char *prefix=network_prefix(nm_ip_address_get_address(a),nm_ip_address_get_prefix(a));
        if (!prefix || g_str_has_prefix(prefix,"fe80:") || g_str_has_suffix(prefix,"/0")) continue;
        g_autofree char *route=g_strdup_printf("%s dev %s",prefix,iface);
        gboolean found=FALSE;
        for (guint j=0;j<out->len;j++) if (!strcmp(out->pdata[j],route)) found=TRUE;
        if (!found) g_ptr_array_add(out,g_strdup(route));
    }
}
static NMDevice *select_uplink(NMClient *nm,const char *preferred,const char *vpn_iface,GVariantBuilder *choices) {
    const GPtrArray *devices=nm_client_get_devices(nm);
    NMDevice *best=NULL; gint64 best_metric=G_MAXINT64;
    for (guint i=0;i<devices->len;i++) {
        NMDevice *d=devices->pdata[i]; NMDeviceType t=nm_device_get_device_type(d);
        if (nm_device_get_state(d)!=NM_DEVICE_STATE_ACTIVATED || !valid_iface(nm_device_get_iface(d))) continue;
        if (network_device_is_shared(d) || nm_device_is_software(d) || (t!=NM_DEVICE_TYPE_ETHERNET && t!=NM_DEVICE_TYPE_WIFI)) continue;
        if (NM_IS_DEVICE_WIFI(d) && nm_device_wifi_get_mode(NM_DEVICE_WIFI(d))!=NM_802_11_MODE_INFRA) continue;
        const char *iface=nm_device_get_iface(d);
        if (!g_strcmp0(iface,vpn_iface) || (preferred && *preferred && strcmp(preferred,iface))) continue;
        NMIPConfig *ip4=nm_device_get_ip4_config(d);
        if (!ip4 || !gateway_valid(nm_ip_config_get_gateway(ip4),AF_INET)) continue;
        if (choices) g_variant_builder_add(choices,"(ss)",iface,t==NM_DEVICE_TYPE_WIFI ? "wifi":"ethernet");
        gint64 metric=G_MAXINT32;
        GPtrArray *routes=nm_ip_config_get_routes(ip4);
        for (guint j=0;j<routes->len;j++) {
            NMIPRoute *r=routes->pdata[j];
            if (nm_ip_route_get_prefix(r)==0 && nm_ip_route_get_metric(r)>=0)
                metric=MIN(metric,nm_ip_route_get_metric(r));
        }
        if (!best || metric<best_metric) { best=d; best_metric=metric; }
    }
    return best;
}

GVariant *network_uplink_settings(NMClient *nm,const char *preferred,const char *vpn_iface) {
    GVariantBuilder choices;
    g_variant_builder_init(&choices,G_VARIANT_TYPE("a(ss)"));
    NMDevice *automatic=select_uplink(nm,NULL,vpn_iface,&choices);
    return g_variant_new("(ssa(ss))",preferred ?: "",automatic ? nm_device_get_iface(automatic):"",&choices);
}

Uplink *network_uplink(NMClient *nm,const char *preferred,const char *vpn_iface,GError **error) {
    NMDevice *best=select_uplink(nm,preferred,vpn_iface,NULL);
    if (!best) {
        if (preferred && *preferred)
            g_set_error(error,G_IO_ERROR,G_IO_ERROR_NOT_FOUND,"指定的物理出口 %s 不可用",preferred);
        else
            g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_NOT_FOUND,"没有找到带 IPv4 网关的物理出口（以太网或 Wi-Fi）");
        return NULL;
    }
    Uplink *u=g_new0(Uplink,1); u->iface=g_strdup(nm_device_get_iface(best));
    u->routes4=g_ptr_array_new_with_free_func(g_free); u->routes6=g_ptr_array_new_with_free_func(g_free);
    u->gateway4=g_strdup(nm_ip_config_get_gateway(nm_device_get_ip4_config(best)));
    const char *const *dns=nm_ip_config_get_nameservers(nm_device_get_ip4_config(best));
    for (guint i=0;dns && dns[i];i++) if (gateway_valid(dns[i],AF_INET)) { u->direct_dns=g_strdup(dns[i]); break; }
    if (!u->direct_dns) u->direct_dns=g_strdup(u->gateway4);
    NMIPConfig *ip6=nm_device_get_ip6_config(best);
    if (ip6 && gateway_valid(nm_ip_config_get_gateway(ip6),AF_INET6)) u->gateway6=g_strdup(nm_ip_config_get_gateway(ip6));
    add_prefixes(u->routes4,nm_device_get_ip4_config(best),u->iface);
    if (u->gateway6) add_prefixes(u->routes6,ip6,u->iface);
    const GPtrArray *devices=nm_client_get_devices(nm);
    for (guint i=0;i<devices->len;i++) {
        NMDevice *d=devices->pdata[i];
        if (!network_device_is_shared(d)) continue;
        add_prefixes(u->routes4,nm_device_get_ip4_config(d),nm_device_get_iface(d));
        if (u->gateway6) add_prefixes(u->routes6,nm_device_get_ip6_config(d),nm_device_get_iface(d));
    }
    return u;
}
