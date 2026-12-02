#include "netns.h"
#include "config.h"
#include <string.h>

static gboolean execute(JsonNode *root,GPtrArray **changed,char **warning,GError **error) {
    g_autofree char *input=json_to_string(root,FALSE),*output=NULL;
    const char *argv[]={PYTHON_PATH,NETNS_HELPER_PATH,NULL};
    if (!policy_run_timeout(argv,input,&output,error,35)) return FALSE;
    if (changed) {
        g_autoptr(JsonParser) parser=json_parser_new();
        if (!json_parser_load_from_data(parser,output,-1,error)) return FALSE;
        JsonArray *keys=json_object_get_array_member(json_node_get_object(json_parser_get_root(parser)),"changed");
        *changed=g_ptr_array_new_with_free_func(g_free);
        for (guint i=0;keys && i<json_array_get_length(keys);i++) g_ptr_array_add(*changed,g_strdup(json_array_get_string_element(keys,i)));
        JsonObject *obj=json_node_get_object(json_parser_get_root(parser));
        if (warning && json_object_has_member(obj,"errors")) {
            JsonObject *errors=json_object_get_object_member(obj,"errors");
            GList *members=json_object_get_members(errors);
            GString *message=g_string_new(NULL);
            for (GList *it=members;it;it=it->next)
                g_string_append_printf(message,"%s%s：%s",message->len ? "；":"",(char*)it->data,json_object_get_string_member(errors,it->data));
            if (message->len) { g_free(*warning); *warning=g_string_free(message,FALSE); } else g_string_free(message,TRUE);
            g_list_free(members);
        }
    }
    return TRUE;
}
gboolean netns_cleanup(GError **error) {
    g_autoptr(JsonNode) root=json_node_new(JSON_NODE_OBJECT);
    JsonObject *obj=json_object_new(); json_node_take_object(root,obj);
    json_object_set_string_member(obj,"action","cleanup"); return execute(root,NULL,NULL,error);
}
gboolean netns_forget(const char *key,GError **error) {
    g_autoptr(JsonNode) root=json_node_new(JSON_NODE_OBJECT);
    JsonObject *obj=json_object_new(); json_node_take_object(root,obj);
    json_object_set_string_member(obj,"action","forget");
    json_object_set_string_member(obj,"key",key);
    return execute(root,NULL,NULL,error);
}
gboolean netns_service_settings(const char *profile,const char *service,gboolean enabled,GError **error) {
    g_autoptr(JsonNode) root=json_node_new(JSON_NODE_OBJECT);
    JsonObject *obj=json_object_new(); json_node_take_object(root,obj);
    json_object_set_string_member(obj,"action",profile ? "set-service":"service-settings");
    if (profile) {
        json_object_set_string_member(obj,"profile",profile);
        json_object_set_string_member(obj,"service",service);
        json_object_set_boolean_member(obj,"enabled",enabled);
    }
    return execute(root,NULL,NULL,error);
}
gboolean netns_apply(Policy *p,const Uplink *u,const char *key,gboolean direct,GPtrArray *addresses,GPtrArray **changed,char **warning,GError **error) {
    g_autoptr(JsonNode) root=json_node_new(JSON_NODE_OBJECT);
    JsonObject *obj=json_object_new(),*config=json_object_new(); json_node_take_object(root,obj);
    json_object_set_string_member(obj,"action",key ? "apply":"reconcile");
    json_object_set_object_member(obj,"config",config);
    json_object_set_string_member(config,"physical",u->iface);
    json_object_set_string_member(config,"gateway",u->gateway4);
    json_object_set_string_member(config,"vpn",p->vpn_iface);
    json_object_set_boolean_member(config,"vpn_up",p->vpn_up);
    json_object_set_string_member(config,"direct_dns",p->direct_dns ?: u->direct_dns ?: u->gateway4);
    json_object_set_string_member(config,"vpn_dns",p->vpn_dns);
    json_object_set_string_member(config,"exception",p->direct_server);
    JsonArray *routes=json_array_new(); json_object_set_array_member(config,"routes",routes);
    for (guint i=0;i<u->routes4->len;i++) json_array_add_string_element(routes,u->routes4->pdata[i]);
    if (key) {
        json_object_set_string_member(obj,"key",key); json_object_set_string_member(obj,"mode",direct ? "direct":"vpn");
        JsonArray *ips=json_array_new(); json_object_set_array_member(obj,"addresses",ips);
        for (guint i=0;addresses && i<addresses->len;i++) json_array_add_string_element(ips,addresses->pdata[i]);
    }
    return execute(root,changed,warning,error);
}
JsonParser *netns_state(void) {
    JsonParser *parser=json_parser_new();
    if (!json_parser_load_from_file(parser,"/run/nmctl/namespaces.json",NULL)) { g_object_unref(parser); return NULL; }
    return parser;
}
static JsonObject *devices(JsonParser *parser) {
    if (!parser || !JSON_NODE_HOLDS_OBJECT(json_parser_get_root(parser))) return NULL;
    return json_object_get_object_member(json_node_get_object(json_parser_get_root(parser)),"devices");
}
/* Desired switch and last confirmed installation on direct-mode namespaces. */
GVariant *netns_service_status(JsonParser *state) {
    JsonObject *ds=devices(state);
    if (!ds) return NULL;
    JsonObject *root=json_node_get_object(json_parser_get_root(state));
    if (!json_object_has_member(root,"service_settings")) return NULL;
    JsonObject *settings=json_object_get_object_member(root,"service_settings");
    GVariantBuilder rows;
    g_variant_builder_init(&rows,G_VARIANT_TYPE("a(ssbuuu)"));
    const char *profiles[]={"usb","default"};
    g_autoptr(GList) keys=json_object_get_members(ds);
    for (guint i=0;i<G_N_ELEMENTS(profiles);i++) {
        const char *profile=profiles[i];
        JsonObject *options=json_object_get_object_member(settings,profile);
        if (!options) continue;
        g_autoptr(GList) names=json_object_get_members(options);
        for (GList *it=names;it;it=it->next) {
            const char *name=it->data;
            guint active=0,known=0,total=0;
            for (GList *k=keys;k;k=k->next) {
                JsonObject *d=json_object_get_object_member(ds,k->data);
                if (g_strcmp0(json_object_get_string_member_with_default(d,"mode",""),"direct") ||
                    g_strcmp0(json_object_get_string_member_with_default(d,"service_profile","default"),profile)) continue;
                total++;
                if (!json_object_get_boolean_member_with_default(d,"ready",FALSE) ||
                    !json_object_get_boolean_member_with_default(d,"attached",FALSE) ||
                    *json_object_get_string_member_with_default(d,"error","") ||
                    !json_object_has_member(d,"enabled_services")) continue;
                known++;
                JsonArray *enabled=json_object_get_array_member(d,"enabled_services");
                for (guint n=0;n<json_array_get_length(enabled);n++)
                    if (g_str_equal(json_array_get_string_element(enabled,n),name)) { active++; break; }
            }
            g_variant_builder_add(&rows,"(ssbuuu)",profile,name,json_object_get_boolean_member(options,name),active,known,total);
        }
    }
    return g_variant_builder_end(&rows);
}
GHashTable *netns_applied_modes(JsonParser *state) {
    GHashTable *applied=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,g_free);
    JsonObject *ds=devices(state); if (!ds) return applied;
    GList *keys=json_object_get_members(ds);
    for (GList *it=keys;it;it=it->next) {
        JsonObject *d=json_object_get_object_member(ds,it->data);
        const char *mode=json_object_get_string_member_with_default(d,"mode","");
        if (json_object_get_boolean_member_with_default(d,"created",FALSE) &&
            json_object_get_boolean_member_with_default(d,"attached",FALSE) &&
            json_object_get_boolean_member_with_default(d,"ready",FALSE) &&
            !*json_object_get_string_member_with_default(d,"error","") &&
            (!strcmp(mode,"direct") || !strcmp(mode,"vpn")))
            g_hash_table_insert(applied,g_strdup(it->data),g_strdup(mode));
    }
    g_list_free(keys); return applied;
}
guint netns_pending_count(GHashTable *selected,GHashTable *applied) {
    GHashTableIter it; gpointer key,value; guint pending=0;
    g_hash_table_iter_init(&it,selected);
    while (g_hash_table_iter_next(&it,&key,&value))
        if (g_strcmp0(g_hash_table_lookup(applied,key),value==POLICY_MODE_VPN ? "vpn":"direct")) pending++;
    return pending;
}
void netns_observer_aliases(JsonParser *state,Observer *observer) {
    JsonObject *ds=devices(state); if (!ds) return;
    GList *keys=json_object_get_members(ds);
    for (GList *it=keys;it;it=it->next) {
        JsonObject *d=json_object_get_object_member(ds,it->data);
        if (json_object_has_member(d,"evidence_after_us"))
            observer_forget_device(observer,it->data,json_object_get_int_member(d,"evidence_after_us"));
        const char *roles[]={"direct","vpn"};
        for (guint j=0;j<2;j++) {
            g_autofree char *mac_key=g_strconcat(roles[j],"_mac",NULL);
            g_autofree char *alias=g_strdup_printf("%s/%s",json_object_get_string_member(d,roles[j]),json_object_get_string_member(d,mac_key));
            observer_alias(observer,alias,it->data);
        }
    }
    g_list_free(keys);
}
GVariant *netns_routes(JsonParser *state,GVariant *routes) {
    JsonObject *ds=devices(state);
    GVariantBuilder list; g_variant_builder_init(&list,G_VARIANT_TYPE("aa{sv}"));
    for (gsize i=0;i<g_variant_n_children(routes);i++) {
        g_autoptr(GVariant) entry=g_variant_get_child_value(routes,i); const char *key="";
        g_variant_lookup(entry,"Key","&s",&key);
        GVariantDict dict; g_variant_dict_init(&dict,entry);
        if (ds && json_object_has_member(ds,key)) {
            JsonObject *d=json_object_get_object_member(ds,key);
            /* The original-interface route lookup bypasses the ingress redirect;
             * it cannot be used as this client's namespace route prediction. */
            g_variant_dict_insert(&dict,"Mode","s","unknown");
            g_variant_dict_insert(&dict,"Egress","s","");
            g_variant_dict_insert(&dict,"RouteResult","s","");
            g_variant_dict_insert(&dict,"QueryMark","s","");
            g_variant_dict_insert(&dict,"Namespace","s",json_object_get_string_member(d,"namespace"));
            g_variant_dict_insert(&dict,"RuleMode","s",json_object_get_string_member(d,"mode"));
            g_variant_dict_insert(&dict,"Detail","s","设备独立 namespace；以真实出口流量为准");
            if (!json_object_get_boolean_member(d,"ready")) {
                const char *fields[]={"ObservedMode","Observed4","Observed6"};
                for (guint j=0;j<3;j++) g_variant_dict_insert(&dict,fields[j],"s","unknown");
                g_variant_dict_insert(&dict,"ObservationDetail","s",json_object_get_string_member_with_default(d,"error","设备独立网络正在更新或被保护规则阻断"));
            }
        }
        g_variant_builder_add_value(&list,g_variant_dict_end(&dict));
    }
    return g_variant_ref_sink(g_variant_builder_end(&list));
}
