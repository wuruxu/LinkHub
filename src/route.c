#define G_LOG_DOMAIN "nmctl-route"
#include "route.h"
#include "config.h"
#include <json-glib/json-glib.h>
#include <string.h>

static JsonObject *object(JsonNode *node) {
    return node && JSON_NODE_HOLDS_OBJECT(node) ? json_node_get_object(node):NULL;
}
static JsonObject *member(JsonObject *obj,const char *name) {
    return obj ? object(json_object_get_member(obj,name)):NULL;
}
static const char *string(JsonObject *obj,const char *name) {
    JsonNode *node=obj ? json_object_get_member(obj,name):NULL;
    return node && JSON_NODE_HOLDS_VALUE(node) && json_node_get_value_type(node)==G_TYPE_STRING ? json_node_get_string(node):"";
}
static JsonArray *array(JsonObject *obj,const char *name) {
    JsonNode *node=obj ? json_object_get_member(obj,name):NULL;
    return node && JSON_NODE_HOLDS_ARRAY(node) ? json_node_get_array(node):NULL;
}
static JsonArray *parse(JsonParser *parser,const char *text,gboolean nft,GError **error) {
    if (!json_parser_load_from_data(parser,text ?: "",-1,error)) return NULL;
    JsonNode *root=json_parser_get_root(parser);
    JsonArray *out=nft ? array(object(root),"nftables") : (JSON_NODE_HOLDS_ARRAY(root) ? json_node_get_array(root):NULL);
    if (!out) g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_INVALID_DATA,"网络状态 JSON 格式不正确");
    return out;
}
static gboolean table_exists(JsonArray *items,const char *name) {
    for (guint i=0;i<json_array_get_length(items);i++) {
        JsonObject *table=member(object(json_array_get_element(items,i)),"table");
        if (!strcmp(string(table,"family"),"inet") && !strcmp(string(table,"name"),name)) return TRUE;
    }
    return FALSE;
}
static void add_elements(GHashTable *modes,JsonArray *elements,const char *mode) {
    for (guint i=0;elements && i<json_array_get_length(elements);i++) {
        JsonObject *elem=object(json_array_get_element(elements,i));
        JsonObject *wrapped=member(elem,"elem");
        if (wrapped) elem=member(wrapped,"val");
        JsonArray *pair=array(elem,"concat");
        if (!pair || json_array_get_length(pair)!=2) continue;
        JsonNode *a=json_array_get_element(pair,0),*b=json_array_get_element(pair,1);
        if (!JSON_NODE_HOLDS_VALUE(a) || !JSON_NODE_HOLDS_VALUE(b) ||
            json_node_get_value_type(a)!=G_TYPE_STRING || json_node_get_value_type(b)!=G_TYPE_STRING) continue;
        const char *iface=json_node_get_string(a),*mac=json_node_get_string(b);
        if (!valid_iface(iface) || !valid_mac(mac)) continue;
        g_autofree char *lower=g_ascii_strdown(mac,-1);
        g_autofree char *key=g_strdup_printf("%s/%s",iface,lower);
        if (g_hash_table_contains(modes,key)) g_hash_table_replace(modes,g_strdup(key),g_strdup("unknown"));
        else g_hash_table_insert(modes,g_strdup(key),g_strdup(mode));
    }
}
static gboolean read_sets(JsonArray *items,GHashTable *modes) {
    gboolean guarded=FALSE;
    g_autoptr(GHashTable) managed=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,g_free);
    for (guint i=0;i<json_array_get_length(items);i++) {
        JsonObject *entry=object(json_array_get_element(items,i)),*set=member(entry,"set");
        if (!strcmp(string(set,"table"),POLICY_NFT) && !strcmp(string(set,"family"),"inet")) {
            const char *name=string(set,"name");
            if (!strcmp(name,"direct") || !strcmp(name,"vpn")) add_elements(modes,array(set,"elem"),name);
            else if (!strcmp(name,"managed") || !strcmp(name,"clients")) add_elements(managed,array(set,"elem"),"unknown");
        }
        JsonObject *rule=member(entry,"rule");
        if (strcmp(string(rule,"table"),POLICY_NFT) || strcmp(string(rule,"chain"),"forward_clients")) continue;
        JsonArray *expr=array(rule,"expr");
        for (guint j=0;expr && j<json_array_get_length(expr);j++) {
            JsonObject *statement=object(json_array_get_element(expr,j));
            if (statement && json_object_has_member(statement,"drop")) guarded=TRUE;
        }
    }
    GHashTableIter it; gpointer key; g_hash_table_iter_init(&it,managed);
    while (g_hash_table_iter_next(&it,&key,NULL))
        if (!g_hash_table_contains(modes,key)) g_hash_table_insert(modes,g_strdup(key),g_strdup("unknown"));
    return guarded;
}
static char *source4(const Client *client) {
    g_auto(GStrv) addresses=g_strsplit(client->neighbor_addresses ?: "",", ",-1);
    for (guint i=0;addresses[i];i++) {
        g_autoptr(GInetAddress) a=g_inet_address_new_from_string(addresses[i]);
        if (a && g_inet_address_get_family(a)==G_SOCKET_FAMILY_IPV4 && valid_host_address(addresses[i])) return g_strdup(addresses[i]);
    }
    return NULL;
}
static GVariant *state(const Client *c,const char *mode,const char *egress,const char *source,
                       const char *detail,gboolean external,const char *configured,const char *mark,const char *output) {
    GVariantBuilder b; g_variant_builder_init(&b,G_VARIANT_TYPE_VARDICT);
    g_autofree char *key=g_strdup_printf("%s/%s",c->iface,c->mac);
    g_variant_builder_add(&b,"{sv}","Key",g_variant_new_string(key));
    g_variant_builder_add(&b,"{sv}","Mode",g_variant_new_string(mode));
    g_variant_builder_add(&b,"{sv}","Egress",g_variant_new_string(egress ?: ""));
    g_variant_builder_add(&b,"{sv}","Source",g_variant_new_string(source ?: ""));
    g_variant_builder_add(&b,"{sv}","Detail",g_variant_new_string(detail ?: ""));
    g_variant_builder_add(&b,"{sv}","External",g_variant_new_boolean(external));
    g_variant_builder_add(&b,"{sv}","RuleMode",g_variant_new_string(configured ?: "unset"));
    g_variant_builder_add(&b,"{sv}","QueryMark",g_variant_new_string(mark));
    g_autofree char *short_output=g_strndup(output ?: "",1024);
    g_variant_builder_add(&b,"{sv}","RouteResult",g_variant_new_string(short_output));
    return g_variant_builder_end(&b);
}
GVariant *route_states_read_filtered(PolicyRunner runner,gpointer data,GPtrArray *clients,
                           const char *physical,const char *vpn,GHashTable *managed) {
    GVariantBuilder result; g_variant_builder_init(&result,G_VARIANT_TYPE("aa{sv}"));
    const char *tables[]={NFT_PATH,"-j","list","tables",NULL};
    const char *own[]={NFT_PATH,"-j","list","table","inet",POLICY_NFT,NULL};
    g_autoptr(JsonParser) parser=json_parser_new();
    g_autoptr(GHashTable) modes=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,g_free);
    g_autofree char *text=NULL; g_autoptr(GError) error=NULL;
    gboolean external=FALSE,guarded=FALSE,available=FALSE;
    if (clients->len && runner(tables,NULL,&text,&error,data)) {
        JsonArray *items=parse(parser,text,TRUE,&error);
        if (items) {
            external=table_exists(items,"usb_vpn");
            gboolean have_own=table_exists(items,POLICY_NFT);
            available=TRUE;
            if (have_own) {
                g_clear_pointer(&text,g_free);
                if (!runner(own,NULL,&text,&error,data)) available=FALSE;
                else {
                    items=parse(parser,text,TRUE,&error);
                    if (!items) available=FALSE;
                    else guarded=read_sets(items,modes);
                }
            }
        }
    }
    gint64 deadline=g_get_monotonic_time()+2*G_USEC_PER_SEC;
    guint queried=0;
    for (guint i=0;i<clients->len;i++) {
        Client *c=clients->pdata[i];
        g_autofree char *ip=source4(c),*key=g_strdup_printf("%s/%s",c->iface,c->mac);
        const char *configured=g_hash_table_lookup(modes,key);
        const char *queried_mark="";
        const char *mode="unknown",*egress="",*detail="路由预判，不代表公网出口或联网已验证";
        g_autofree char *output=NULL; g_autoptr(GError) e=NULL;
        if (!available) detail=error ? error->message:"无法读取防火墙状态";
        else if (external && configured) detail="usb-vpn 与 nmctl 规则同时存在，无法可靠判定";
        else if (configured && !strcmp(configured,"unknown")) detail="设备同时出现在直连与 VPN 规则中";
        else if (managed && g_hash_table_contains(managed,key)) detail="设备独立 namespace；跳过原接口路由查询";
        else if (!ip) detail="缺少有效 IPv4 邻居地址，无法判定路由";
        else if (guarded && configured) { mode="blocked"; detail="设备转发保护规则正在阻断流量"; }
        else if (!valid_iface(c->iface) || !valid_mac(c->mac)) detail="设备标识无效";
        else if (queried>=64 || g_get_monotonic_time()>deadline) detail="本轮路由查询达到时间或数量上限";
        else {
            const char *mark=!g_strcmp0(configured,"direct") ? POLICY_MARK : (!g_strcmp0(configured,"vpn") ? POLICY_VPN_MARK:"0");
            const char *args[]={IP_PATH,"-j","-4","route","get","1.1.1.1","from",ip,"iif",c->iface,"mark",mark,NULL};
            g_debug("phase=route-query device=%s configured=%s source=%s iif=%s mark=%s physical=%s vpn=%s",key,configured ?: "unset",ip,c->iface,mark,physical ?: "unknown",vpn ?: "unknown");
            queried_mark=mark;
            queried++;
            if (!runner(args,NULL,&output,&e,data)) {
                detail=e ? e->message:"路由查询失败";
                if (e && (strstr(e->message,"Network is unreachable") || strstr(e->message,"No route to host"))) mode="blocked";
            } else {
                g_debug("phase=route-result device=%s output=%.4096s",key,output ?: "");
                JsonArray *routes=parse(parser,output,FALSE,&e);
                if (!routes || json_array_get_length(routes)!=1) detail=e ? e->message:"路由结果不唯一";
                else {
                    JsonObject *route=object(json_array_get_element(routes,0));
                    const char *type=string(route,"type");
                    egress=string(route,"dev");
                    if (!strcmp(type,"unreachable") || !strcmp(type,"prohibit") || !strcmp(type,"blackhole")) mode="blocked";
                    else if (valid_iface(egress)) {
                        if (!g_strcmp0(egress,vpn)) mode="vpn";
                        else if (physical && !strcmp(egress,physical)) mode="direct";
                        else mode="other";
                    } else detail="路由结果未包含有效出口";
                }
            }
        }
        g_debug("phase=route-preview device=%s configured=%s mode=%s egress=%s external=%d detail=%s",key,configured ?: "unset",mode,egress,external,detail);
        g_variant_builder_add_value(&result,state(c,mode,egress,ip,detail,external,configured,queried_mark,output));
    }
    return g_variant_ref_sink(g_variant_builder_end(&result));
}

GVariant *route_states_read(PolicyRunner runner,gpointer data,GPtrArray *clients,const char *physical,const char *vpn) {
    return route_states_read_filtered(runner,data,clients,physical,vpn,NULL);
}
