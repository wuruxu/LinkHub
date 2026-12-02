#include "selections.h"
#include "policy.h"
#include <string.h>

static gboolean valid_key(const char *key) {
    g_auto(GStrv) parts=g_strsplit(key,"/",-1);
    return g_strv_length(parts)==2 && valid_iface(parts[0]) && valid_mac(parts[1]);
}
GHashTable *selections_load(const char *path,GError **error) {
    GHashTable *modes=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,NULL);
    g_autoptr(GKeyFile) file=g_key_file_new(); g_autoptr(GError) e=NULL;
    if (!g_key_file_load_from_file(file,path,G_KEY_FILE_NONE,&e)) {
        if (g_error_matches(e,G_FILE_ERROR,G_FILE_ERROR_NOENT)) return modes;
        g_propagate_error(error,g_steal_pointer(&e)); g_hash_table_unref(modes); return NULL;
    }
    g_auto(GStrv) groups=g_key_file_get_groups(file,NULL);
    for (guint i=0;groups[i];i++) {
        g_autofree char *mode=g_key_file_get_string(file,groups[i],"Mode",NULL);
        if (!valid_key(groups[i]) || (g_strcmp0(mode,"direct") && g_strcmp0(mode,"vpn"))) {
            g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_INVALID_DATA,"保存的设备模式格式无效，保留文件等待修复");
            g_hash_table_unref(modes); return NULL;
        }
        g_autofree char *key=g_ascii_strdown(groups[i],-1);
        /* Interface names are case-sensitive; only normalize the MAC. */
        char *slash=strchr(key,'/'); memcpy(key,groups[i],slash-key);
        g_hash_table_insert(modes,g_steal_pointer(&key),!strcmp(mode,"vpn") ? POLICY_MODE_VPN:GINT_TO_POINTER(1));
    }
    return modes;
}
gboolean selections_save(const char *path,GHashTable *modes,GError **error) {
    g_autoptr(GKeyFile) file=g_key_file_new(); GHashTableIter it; gpointer key,value;
    g_hash_table_iter_init(&it,modes);
    while (g_hash_table_iter_next(&it,&key,&value)) {
        if (!valid_key(key) || (value!=POLICY_MODE_VPN && value!=GINT_TO_POINTER(1))) {
            g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_INVALID_ARGUMENT,"设备模式不可保存"); return FALSE;
        }
        g_key_file_set_string(file,key,"Mode",value==POLICY_MODE_VPN ? "vpn":"direct");
    }
    gsize length; g_autofree char *text=g_key_file_to_data(file,&length,error);
    return text && g_file_set_contents_full(path,text,length,G_FILE_SET_CONTENTS_CONSISTENT|G_FILE_SET_CONTENTS_DURABLE,0600,error);
}

gboolean selection_client_present(GPtrArray *clients,const char *mac) {
    Client *c=client_find(clients,mac);
    return c && (!c->wired || c->neighbor_valid);
}

GVariant *selections_offline(GHashTable *modes,GPtrArray *shares) {
    GVariantBuilder rows;
    g_variant_builder_init(&rows,G_VARIANT_TYPE("a(sss)"));
    g_autoptr(GList) keys=g_list_sort(g_hash_table_get_keys(modes),(GCompareFunc)g_strcmp0);
    for (GList *it=keys;it;it=it->next) {
        g_auto(GStrv) parts=g_strsplit(it->data,"/",2);
        gboolean offline=TRUE;
        for (guint i=0;i<shares->len;i++) {
            SharedNetwork *h=shares->pdata[i];
            if (g_str_equal(parts[0],h->iface)) {
                offline=h->clients && !selection_client_present(h->clients,parts[1]);
                break;
            }
        }
        if (offline) g_variant_builder_add(&rows,"(sss)",parts[0],parts[1],
            g_hash_table_lookup(modes,it->data)==POLICY_MODE_VPN ? "vpn":"direct");
    }
    return g_variant_builder_end(&rows);
}

/* The empty interface means automatic. A missing file uses the startup default. */
char *interface_preference_load(const char *path,const char *group,const char *fallback,GError **error) {
    g_autoptr(GKeyFile) file=g_key_file_new();
    g_autoptr(GError) load_error=NULL;
    if (!g_key_file_load_from_file(file,path,G_KEY_FILE_NONE,&load_error)) {
        if (g_error_matches(load_error,G_FILE_ERROR,G_FILE_ERROR_NOENT)) return g_strdup(fallback ?: "");
        g_propagate_error(error,g_steal_pointer(&load_error));
        return NULL;
    }
    char *iface=g_key_file_get_string(file,group,"Interface",error);
    if (iface && !valid_iface(iface) && (*iface || !g_str_equal(group,"Uplink"))) {
        g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_INVALID_DATA,"保存的接口名称无效");
        g_clear_pointer(&iface,g_free);
    }
    return iface;
}

gboolean interface_preference_save(const char *path,const char *group,const char *iface,GError **error) {
    if (!iface || (!valid_iface(iface) && (*iface || !g_str_equal(group,"Uplink")))) {
        g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_INVALID_ARGUMENT,"接口名称无效");
        return FALSE;
    }
    g_autoptr(GKeyFile) file=g_key_file_new();
    g_key_file_set_string(file,group,"Interface",iface);
    gsize length;
    g_autofree char *text=g_key_file_to_data(file,&length,error);
    return text && g_file_set_contents_full(path,text,length,G_FILE_SET_CONTENTS_CONSISTENT|G_FILE_SET_CONTENTS_DURABLE,0600,error);
}
