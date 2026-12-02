#include "accounting.h"
#include "config.h"
#include <json-glib/json-glib.h>
#include <glib/gstdio.h>
#include <string.h>

char *accounting_counter_name(const Client *c,gboolean upload) {
    g_autofree char *key=g_strdup_printf("%s/%s",c->iface,c->mac);
    g_autofree char *hash=g_compute_checksum_for_string(G_CHECKSUM_SHA256,key,-1);
    return g_strdup_printf("%s_%.32s",upload ? "up":"down",hash);
}
static gint compare_strings(gconstpointer a,gconstpointer b) {
    return strcmp(*(char *const *)a,*(char *const *)b);
}
char *accounting_rules(GPtrArray *clients,GError **error) {
    GPtrArray *lines=g_ptr_array_new_with_free_func(g_free);
    g_autoptr(JsonParser) ns=json_parser_new(); JsonObject *devices=NULL;
    if (json_parser_load_from_file(ns,"/run/nmctl/namespaces.json",NULL) && JSON_NODE_HOLDS_OBJECT(json_parser_get_root(ns)))
        devices=json_object_get_object_member(json_node_get_object(json_parser_get_root(ns)),"devices");
    if (clients->len>512) goto invalid;
    for (guint i=0;i<clients->len;i++) {
        Client *c=clients->pdata[i];
        if (!valid_iface(c->iface) || !valid_mac(c->mac)) goto invalid;
        g_autofree char *up=accounting_counter_name(c,TRUE),*down=accounting_counter_name(c,FALSE);
        g_autofree char *key=g_strdup_printf("%s/%s",c->iface,c->mac);
        if (devices && json_object_has_member(devices,key)) {
            JsonObject *d=json_object_get_object_member(devices,key);
            const char *roles[]={"direct","vpn"};
            for (guint j=0;j<2;j++) {
                const char *iface=json_object_get_string_member(d,roles[j]);
                if (!valid_iface(iface)) goto invalid;
                g_ptr_array_add(lines,g_strdup_printf("add rule inet " ACCOUNTING_TABLE " traffic iifname \"%s\" ct direction original counter name %s\n",iface,up));
                g_ptr_array_add(lines,g_strdup_printf("add rule inet " ACCOUNTING_TABLE " traffic oifname \"%s\" ct direction reply counter name %s\n",iface,down));
            }
        }
        g_ptr_array_add(lines,g_strdup_printf("add rule inet " ACCOUNTING_TABLE " traffic iifname \"%s\" ether saddr %s counter name %s\n",c->iface,c->mac,up));
        /* Only actual neighbor mappings own download addresses, never DHCP guesses. */
        g_auto(GStrv) ips=g_strsplit(c->neighbor_addresses ?: "",", ",-1);
        for (guint j=0;ips[j];j++) {
            if (!*ips[j]) continue;
            if (!valid_host_address(ips[j])) goto invalid;
            g_ptr_array_add(lines,g_strdup_printf("add rule inet " ACCOUNTING_TABLE " traffic oifname \"%s\" %s daddr %s counter name %s\n",c->iface,strchr(ips[j],':') ? "ip6":"ip",ips[j],down));
        }
    }
    g_ptr_array_sort(lines,compare_strings);
    GString *s=g_string_new(NULL);
    for (guint i=0;i<lines->len;i++) g_string_append(s,lines->pdata[i]);
    g_ptr_array_unref(lines); return g_string_free(s,FALSE);
invalid:
    g_ptr_array_unref(lines);
    g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_INVALID_ARGUMENT,"有线计数器的接口、地址无效，或设备超过 512 台"); return NULL;
}
static const char *string_member(JsonObject *object,const char *key) {
    JsonNode *node=json_object_get_member(object,key);
    return node && JSON_NODE_HOLDS_VALUE(node) && json_node_get_value_type(node)==G_TYPE_STRING ? json_node_get_string(node):NULL;
}
gboolean accounting_parse(const char *json,GPtrArray *clients,GError **error) {
    g_autoptr(JsonParser) parser=json_parser_new();
    if (!json_parser_load_from_data(parser,json,-1,error)) return FALSE;
    JsonNode *root=json_parser_get_root(parser);
    if (!JSON_NODE_HOLDS_OBJECT(root)) goto invalid;
    JsonNode *entries=json_object_get_member(json_node_get_object(root),"nftables");
    if (!entries || !JSON_NODE_HOLDS_ARRAY(entries)) goto invalid;
    GHashTable *counts=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,g_free);
    JsonArray *array=json_node_get_array(entries);
    for (guint i=0;i<json_array_get_length(array);i++) {
        JsonNode *entry=json_array_get_element(array,i);
        if (!JSON_NODE_HOLDS_OBJECT(entry)) continue;
        JsonNode *node=json_object_get_member(json_node_get_object(entry),"counter");
        if (!node || !JSON_NODE_HOLDS_OBJECT(node)) continue;
        JsonObject *obj=json_node_get_object(node);
        if (g_strcmp0(string_member(obj,"family"),"inet") || g_strcmp0(string_member(obj,"table"),ACCOUNTING_TABLE)) continue;
        const char *name=string_member(obj,"name"); JsonNode *bytes=json_object_get_member(obj,"bytes");
        if (!name || !bytes || !JSON_NODE_HOLDS_VALUE(bytes) || json_node_get_value_type(bytes)!=G_TYPE_INT64 || json_node_get_int(bytes)<0) continue;
        guint64 *value=g_new(guint64,1); *value=json_node_get_int(bytes);
        g_hash_table_replace(counts,g_strdup(name),value);
    }
    gint64 now=g_get_monotonic_time();
    for (guint i=0;i<clients->len;i++) {
        Client *c=clients->pdata[i];
        g_autofree char *up=accounting_counter_name(c,TRUE),*down=accounting_counter_name(c,FALSE);
        guint64 *rx=g_hash_table_lookup(counts,up),*tx=g_hash_table_lookup(counts,down);
        c->has_rx=rx!=NULL; c->has_tx=tx && c->neighbor_addresses && *c->neighbor_addresses;
        if (rx) c->rx=*rx;
        if (tx) c->tx=*tx;
        c->sampled_at=now;
    }
    g_hash_table_unref(counts); return TRUE;
invalid:
    g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_INVALID_DATA,"nftables 返回了无效的计数器 JSON"); return FALSE;
}
static gboolean has_table(const char *tables) {
    g_auto(GStrv) lines=g_strsplit(tables ?: "","\n",-1);
    for (guint i=0;lines[i];i++) if (!strcmp(g_strstrip(lines[i]),"table inet " ACCOUNTING_TABLE)) return TRUE;
    return FALSE;
}
static gboolean table_owned(const char *json) {
    g_autoptr(JsonParser) parser=json_parser_new();
    if (!json_parser_load_from_data(parser,json,-1,NULL)) return FALSE;
    JsonNode *root=json_parser_get_root(parser);
    if (!JSON_NODE_HOLDS_OBJECT(root)) return FALSE;
    JsonNode *entries=json_object_get_member(json_node_get_object(root),"nftables");
    if (!entries || !JSON_NODE_HOLDS_ARRAY(entries)) return FALSE;
    JsonArray *array=json_node_get_array(entries);
    for (guint i=0;i<json_array_get_length(array);i++) {
        JsonNode *entry=json_array_get_element(array,i);
        if (!JSON_NODE_HOLDS_OBJECT(entry)) continue;
        JsonNode *table=json_object_get_member(json_node_get_object(entry),"table");
        if (!table || !JSON_NODE_HOLDS_OBJECT(table)) continue;
        JsonObject *object=json_node_get_object(table);
        if (!g_strcmp0(string_member(object,"family"),"inet") &&
            !g_strcmp0(string_member(object,"name"),ACCOUNTING_TABLE) &&
            !g_strcmp0(string_member(object,"comment"),"nmctl accounting v1")) return TRUE;
    }
    return FALSE;
}
void accounting_clear(Accounting *a) {
    g_clear_pointer(&a->keys,g_hash_table_unref); g_clear_pointer(&a->rules,g_free);
}
gboolean accounting_cleanup(Accounting *a,GError **error) {
    if (!a->owned) return TRUE;
    const char *list[]={NFT_PATH,"list","tables",NULL};
    g_autofree char *tables=NULL;
    if (!a->runner(list,NULL,&tables,error,a->runner_data)) return FALSE;
    if (has_table(tables)) {
        const char *inspect[]={NFT_PATH,"-j","list","table","inet",ACCOUNTING_TABLE,NULL};
        g_autofree char *json=NULL;
        if (!a->runner(inspect,NULL,&json,error,a->runner_data)) return FALSE;
        if (!table_owned(json)) {
            g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_PERMISSION_DENIED,"统计表的所有权标记不匹配，保留该表和恢复日志"); return FALSE;
        }
        const char *del[]={NFT_PATH,"delete","table","inet",ACCOUNTING_TABLE,NULL};
        if (!a->runner(del,NULL,NULL,error,a->runner_data)) return FALSE;
    }
    if (g_unlink(a->journal)<0 && g_file_test(a->journal,G_FILE_TEST_EXISTS)) {
        g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_FAILED,"无法移除流量统计恢复日志"); return FALSE;
    }
    a->owned=FALSE; accounting_clear(a); return TRUE;
}
gboolean accounting_recover(Accounting *a,GError **error) {
    a->owned=g_file_test(a->journal,G_FILE_TEST_EXISTS); return accounting_cleanup(a,error);
}
gboolean accounting_update(Accounting *a,GPtrArray *clients,GError **error) {
    if (!clients->len) return accounting_cleanup(a,error);
    if (a->owned && !a->keys && !accounting_cleanup(a,error)) return FALSE;
    g_autofree char *rules=accounting_rules(clients,error);
    if (!rules) return FALSE;
    gboolean create=!a->owned;
    if (create) {
        const char *list[]={NFT_PATH,"list","tables",NULL}; g_autofree char *tables=NULL;
        if (!a->runner(list,NULL,&tables,error,a->runner_data)) return FALSE;
        if (has_table(tables)) {
            g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_EXISTS,"流量统计表 nmctl_accounting 已被占用"); return FALSE;
        }
    }
    if (create || g_strcmp0(a->rules,rules)) {
        GHashTable *next=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,NULL);
        gboolean counters_changed=create;
        GString *script=g_string_new(NULL);
        if (create) g_string_append(script,"create table inet " ACCOUNTING_TABLE " { comment \"nmctl accounting v1\"; }\nadd chain inet " ACCOUNTING_TABLE " traffic { type filter hook forward priority 10; policy accept; }\n");
        else g_string_append(script,"flush chain inet " ACCOUNTING_TABLE " traffic\n");
        for (guint i=0;i<clients->len;i++) for (int up=0;up<2;up++) {
            char *name=accounting_counter_name(clients->pdata[i],up);
            if (!g_hash_table_contains(next,name) && (!a->keys || !g_hash_table_contains(a->keys,name))) {
                counters_changed=TRUE; g_string_append_printf(script,"add counter inet " ACCOUNTING_TABLE " %s\n",name);
            }
            g_hash_table_add(next,name);
        }
        if (a->keys) {
            GHashTableIter it; gpointer name; g_hash_table_iter_init(&it,a->keys);
            while (g_hash_table_iter_next(&it,&name,NULL)) if (!g_hash_table_contains(next,name)) {
                counters_changed=TRUE; g_string_append_printf(script,"delete counter inet " ACCOUNTING_TABLE " %s\n",(char*)name);
            }
        }
        g_string_append(script,rules);
        gboolean ok=TRUE;
        if (create) {
            ok=g_file_set_contents(a->journal,"nmctl accounting v1\n",-1,error);
            if (ok) a->owned=TRUE;
        }
        const char *apply[]={NFT_PATH,"-f","-",NULL};
        if (ok) ok=a->runner(apply,script->str,NULL,error,a->runner_data);
        g_string_free(script,TRUE);
        if (!ok) {
            g_hash_table_unref(next);
            if (create && a->owned) {
                GError *cleanup_error=NULL;
                if (!accounting_cleanup(a,&cleanup_error)) {
                    g_prefix_error(error,"流量计数清理失败 (%s)：",cleanup_error->message); g_clear_error(&cleanup_error);
                }
            }
            return FALSE;
        }
        if (counters_changed) a->generation=g_get_monotonic_time();
        g_clear_pointer(&a->keys,g_hash_table_unref); a->keys=next;
        g_free(a->rules); a->rules=g_steal_pointer(&rules);
    }
    const char *read[]={NFT_PATH,"-j","list","table","inet",ACCOUNTING_TABLE,NULL};
    g_autofree char *json=NULL;
    if (!a->runner(read,NULL,&json,error,a->runner_data) || !accounting_parse(json,clients,error)) return FALSE;
    for (guint i=0;i<clients->len;i++) ((Client*)clients->pdata[i])->stats_generation=a->generation;
    return TRUE;
}
