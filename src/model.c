#include "nmctl.h"
#include <arpa/inet.h>
#include <net/if.h>
#include <string.h>

gboolean valid_iface(const char *s) {
    if (!s || !*s || strlen(s) >= IFNAMSIZ) return FALSE;
    for (; *s; s++) if (!g_ascii_isalnum(*s) && !strchr("_.-", *s)) return FALSE;
    return TRUE;
}
gboolean valid_mac(const char *s) {
    if (!s || strlen(s) != 17) return FALSE;
    for (int i=0; i<17; i++) {
        if (i%3 == 2) { if (s[i] != ':') return FALSE; }
        else if (!g_ascii_isxdigit(s[i])) return FALSE;
    }
    return TRUE;
}
void client_free(Client *c) {
    if (!c) return;
    g_free(c->iface); g_free(c->mac); g_free(c->name); g_free(c->addresses); g_free(c->neighbor_addresses); g_free(c->vendor); g_free(c->identity_reason); g_free(c);
}
void share_free(SharedNetwork *h) {
    if (!h) return;
    g_free(h->iface); g_free(h->name); g_free(h->error);
    g_clear_pointer(&h->clients, g_ptr_array_unref); g_free(h);
}
void uplink_free(Uplink *u) {
    if (!u) return;
    g_free(u->iface); g_free(u->gateway4); g_free(u->gateway6); g_free(u->direct_dns);
    g_ptr_array_unref(u->routes4); g_ptr_array_unref(u->routes6); g_free(u);
}
char *network_prefix(const char *address, guint prefix) {
    guint8 bytes[16]; char out[INET6_ADDRSTRLEN];
    int family = strchr(address, ':') ? AF_INET6 : AF_INET;
    guint bits = family == AF_INET ? 32 : 128;
    if (prefix > bits || inet_pton(family, address, bytes) != 1) return NULL;
    for (guint i=prefix; i<bits; i++) bytes[i/8] &= ~(1u << (7-i%8));
    inet_ntop(family, bytes, out, sizeof out);
    return g_strdup_printf("%s/%u", out, prefix);
}
char *uplink_fingerprint(const Uplink *u) {
    GString *s = g_string_new(u->iface);
    g_string_append_printf(s, "|%s|%s", u->gateway4 ?: "", u->gateway6 ?: "");
    g_string_append_printf(s,"|dns:%s",u->direct_dns ?: "");
    for (guint i=0; i<u->routes4->len; i++) g_string_append_printf(s,"|4:%s", (char*)u->routes4->pdata[i]);
    for (guint i=0; i<u->routes6->len; i++) g_string_append_printf(s,"|6:%s", (char*)u->routes6->pdata[i]);
    return g_string_free(s,FALSE);
}

Client *client_find(GPtrArray *clients,const char *mac) {
    for (guint i=0;i<clients->len;i++) {
        Client *c=clients->pdata[i];
        if (!g_ascii_strcasecmp(c->mac,mac)) return c;
    }
    return NULL;
}
gboolean valid_host_address(const char *address) {
    g_autoptr(GInetAddress) a=g_inet_address_new_from_string(address);
    return a && !g_inet_address_get_is_any(a) && !g_inet_address_get_is_loopback(a) &&
        !g_inet_address_get_is_multicast(a) && strcmp(address,"255.255.255.255");
}
static void append_address(char **list,const char *address) {
    g_auto(GStrv) items=g_strsplit(*list ?: "",", ",-1);
    for (guint i=0;items[i];i++) if (!strcmp(items[i],address)) return;
    char *next=*list ? g_strdup_printf("%s, %s",*list,address) : g_strdup(address);
    g_free(*list); *list=next;
}
void client_add_address(Client *c,const char *address,gboolean neighbor) {
    if (!valid_host_address(address)) return;
    append_address(&c->addresses,address);
    if (neighbor) append_address(&c->neighbor_addresses,address);
}
GPtrArray *client_ipv4_neighbors(const Client *c) {
    GPtrArray *ips=g_ptr_array_new_with_free_func(g_free);
    g_auto(GStrv) addresses=g_strsplit(c->neighbor_addresses ?: "",", ",-1);
    for (guint i=0;addresses[i];i++) {
        g_autoptr(GInetAddress) ip=g_inet_address_new_from_string(addresses[i]);
        if (ip && g_inet_address_get_family(ip)==G_SOCKET_FAMILY_IPV4 && valid_host_address(addresses[i]))
            g_ptr_array_add(ips,g_strdup(addresses[i]));
    }
    return ips;
}
const char *client_state_label(const Client *c) {
    if (!c->wired) return "已关联";
    if (c->state==CLIENT_REACHABLE) return "近期有响应";
    if (c->state==CLIENT_FAILED) return "邻居探测失败 · 可能离线";
    return c->lease_valid ? "租约有效 · 在线待确认" : "邻居缓存 · 在线待确认";
}
GVariant *client_to_variant(const Client *c) {
    GVariantBuilder b; g_variant_builder_init(&b,G_VARIANT_TYPE_VARDICT);
#define STR(k,v) g_variant_builder_add(&b,"{sv}",k,g_variant_new_string((v) ?: ""))
#define BOOL(k,v) g_variant_builder_add(&b,"{sv}",k,g_variant_new_boolean(v))
    STR("Interface",c->iface); STR("MAC",c->mac); STR("Name",c->name); STR("Addresses",c->addresses);
    STR("NeighborAddresses",c->neighbor_addresses);
    STR("Vendor",c->vendor); STR("IdentityReason",c->identity_reason);
    BOOL("MacLocal",c->mac_local);
    g_variant_builder_add(&b,"{sv}","DeviceKind",g_variant_new_uint32(c->device_kind));
    g_variant_builder_add(&b,"{sv}","NameSource",g_variant_new_uint32(c->name_source));
    BOOL("Wired",c->wired); BOOL("NeighborValid",c->neighbor_valid); BOOL("LeaseValid",c->lease_valid);
    BOOL("HasRx",c->has_rx); BOOL("HasTx",c->has_tx);
    BOOL("HasSignal",c->has_signal);
    g_variant_builder_add(&b,"{sv}","Signal",g_variant_new_int32(c->signal));
    g_variant_builder_add(&b,"{sv}","Connected",g_variant_new_uint32(c->connected));
    g_variant_builder_add(&b,"{sv}","RxMbps",g_variant_new_double(c->rx_mbps));
    g_variant_builder_add(&b,"{sv}","TxMbps",g_variant_new_double(c->tx_mbps));
    g_variant_builder_add(&b,"{sv}","State",g_variant_new_uint32(c->state));
    g_variant_builder_add(&b,"{sv}","Rx",g_variant_new_uint64(c->rx));
    g_variant_builder_add(&b,"{sv}","Tx",g_variant_new_uint64(c->tx));
    g_variant_builder_add(&b,"{sv}","SampledAt",g_variant_new_int64(c->sampled_at));
    g_variant_builder_add(&b,"{sv}","StatsGeneration",g_variant_new_int64(c->stats_generation));
#undef STR
#undef BOOL
    return g_variant_builder_end(&b);
}
Client *client_from_variant(GVariant *dict) {
    const char *iface=NULL,*mac=NULL;
    if (!g_variant_lookup(dict,"Interface","&s",&iface) || !g_variant_lookup(dict,"MAC","&s",&mac) || !valid_iface(iface) || !valid_mac(mac)) return NULL;
    Client *c=g_new0(Client,1); c->iface=g_strdup(iface); c->mac=g_strdup(mac);
    const char *s=NULL;
#define READSTR(k,field) if (g_variant_lookup(dict,k,"&s",&s) && *s) c->field=g_strdup(s)
    READSTR("Name",name); READSTR("Addresses",addresses); READSTR("NeighborAddresses",neighbor_addresses);
    READSTR("Vendor",vendor); READSTR("IdentityReason",identity_reason);
#undef READSTR
    guint kind=DEVICE_UNKNOWN,source=NAME_NONE;
    g_variant_lookup(dict,"DeviceKind","u",&kind); g_variant_lookup(dict,"NameSource","u",&source);
    c->device_kind=kind<=DEVICE_ANDROID ? kind:DEVICE_UNKNOWN;
    c->name_source=source<=NAME_MDNS ? source:NAME_NONE;
    g_variant_lookup(dict,"MacLocal","b",&c->mac_local);
    g_variant_lookup(dict,"Wired","b",&c->wired);
    g_variant_lookup(dict,"NeighborValid","b",&c->neighbor_valid);
    g_variant_lookup(dict,"LeaseValid","b",&c->lease_valid);
    g_variant_lookup(dict,"HasRx","b",&c->has_rx); g_variant_lookup(dict,"HasTx","b",&c->has_tx);
    g_variant_lookup(dict,"HasSignal","b",&c->has_signal);
    g_variant_lookup(dict,"Signal","i",&c->signal);
    g_variant_lookup(dict,"Connected","u",&c->connected);
    g_variant_lookup(dict,"RxMbps","d",&c->rx_mbps); g_variant_lookup(dict,"TxMbps","d",&c->tx_mbps);
    guint state=CLIENT_UNCONFIRMED; g_variant_lookup(dict,"State","u",&state);
    c->state=state<=CLIENT_FAILED ? state : CLIENT_UNCONFIRMED;
    g_variant_lookup(dict,"Rx","t",&c->rx); g_variant_lookup(dict,"Tx","t",&c->tx);
    g_variant_lookup(dict,"SampledAt","x",&c->sampled_at);
    g_variant_lookup(dict,"StatsGeneration","x",&c->stats_generation); return c;
}

GVariant *shares_to_variant(GPtrArray *shares,gboolean wired_only) {
    GVariantBuilder list; g_variant_builder_init(&list,G_VARIANT_TYPE("aa{sv}"));
    for (guint i=0;shares && i<shares->len;i++) {
        SharedNetwork *h=shares->pdata[i]; if (wired_only && !h->wired) continue;
        GVariantBuilder b,clients;
        g_variant_builder_init(&b,G_VARIANT_TYPE_VARDICT); g_variant_builder_init(&clients,G_VARIANT_TYPE("aa{sv}"));
        for (guint j=0;h->clients && j<h->clients->len;j++) g_variant_builder_add_value(&clients,client_to_variant(h->clients->pdata[j]));
        g_variant_builder_add(&b,"{sv}","Interface",g_variant_new_string(h->iface));
        g_variant_builder_add(&b,"{sv}","Wired",g_variant_new_boolean(h->wired));
        g_variant_builder_add(&b,"{sv}","Error",g_variant_new_string(h->error ?: ""));
        g_variant_builder_add(&b,"{sv}","Clients",g_variant_builder_end(&clients));
        g_variant_builder_add_value(&list,g_variant_builder_end(&b));
    }
    return g_variant_builder_end(&list);
}
void shares_apply_snapshot(GPtrArray *shares,GVariant *snapshot,gint64 at,gint64 now) {
    if (!snapshot || !g_variant_is_of_type(snapshot,G_VARIANT_TYPE("aa{sv}")) || at<=0 || at>now || now-at>10*G_USEC_PER_SEC) return;
    for (guint i=0;i<shares->len;i++) {
        SharedNetwork *h=shares->pdata[i];
        for (gsize j=0;j<g_variant_n_children(snapshot);j++) {
            g_autoptr(GVariant) entry=g_variant_get_child_value(snapshot,j);
            const char *iface=NULL,*error=NULL; gboolean wired=TRUE; /* Legacy WiredShares. */
            g_variant_lookup(entry,"Interface","&s",&iface); g_variant_lookup(entry,"Wired","b",&wired);
            if (g_strcmp0(iface,h->iface) || wired!=h->wired) continue;
            g_autoptr(GVariant) list=g_variant_lookup_value(entry,"Clients",G_VARIANT_TYPE("aa{sv}"));
            if (!list) continue;
            g_clear_pointer(&h->clients,g_ptr_array_unref); g_clear_pointer(&h->error,g_free);
            h->clients=g_ptr_array_new_with_free_func((GDestroyNotify)client_free);
            g_variant_lookup(entry,"Error","&s",&error); if (error && *error) h->error=g_strdup(error);
            for (gsize k=0;k<g_variant_n_children(list);k++) {
                g_autoptr(GVariant) dict=g_variant_get_child_value(list,k);
                Client *c=client_from_variant(dict);
                if (c && !g_strcmp0(c->iface,h->iface) && c->wired==h->wired) g_ptr_array_add(h->clients,c);
                else client_free(c);
            }
            break;
        }
    }
}

const char *route_action_label(const char *mode,gboolean direct) {
    if (!g_strcmp0(mode,"direct")) return direct ? NULL:"切回 VPN";
    if (!g_strcmp0(mode,"vpn")) return direct ? "绕过 VPN":NULL;
    return direct ? "设为直连":"设为 VPN";
}

const char *device_kind_label(DeviceKind kind) {
    switch (kind) {
    case DEVICE_APPLE: return "苹果设备";
    case DEVICE_WINDOWS: return "Windows 设备";
    case DEVICE_ANDROID: return "Android 设备";
    default: return "未知";
    }
}
