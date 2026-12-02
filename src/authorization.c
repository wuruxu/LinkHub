#define G_LOG_DOMAIN "nmctl-auth"
#include "authorization.h"

#define AUTH_PENDING GINT_TO_POINTER(1)
#define AUTH_GRANTED GINT_TO_POINTER(2)
struct AuthorizationCache {
    gint references;
    GDBusConnection *bus;
    GHashTable *clients;
    guint subscription;
    gulong closed_handler;
    gboolean closing;
};
static AuthorizationCache *cache_ref(AuthorizationCache *cache) {
    g_atomic_int_inc(&cache->references); return cache;
}
static void cache_unref(gpointer data) {
    AuthorizationCache *cache=data;
    if (!g_atomic_int_dec_and_test(&cache->references)) return;
    g_hash_table_unref(cache->clients); g_object_unref(cache->bus); g_free(cache);
}
static gboolean usable(AuthorizationCache *cache,const char *sender) {
    return cache && !cache->closing && !g_dbus_connection_is_closed(cache->bus) &&
        sender && g_dbus_is_unique_name(sender);
}
void authorization_cache_forget(AuthorizationCache *cache,const char *sender) {
    if (cache && sender && g_hash_table_remove(cache->clients,sender))
        g_message("authorization-cache revoked caller=%s",sender);
}
static void owner_changed(GDBusConnection *bus,const char *sender,const char *path,
                          const char *interface,const char *signal,GVariant *parameters,gpointer data) {
    (void)bus; (void)sender; (void)path; (void)interface; (void)signal;
    AuthorizationCache *cache=data;
    if (cache->closing) return;
    const char *name,*old_owner,*new_owner;
    g_variant_get(parameters,"(&s&s&s)",&name,&old_owner,&new_owner);
    if (*name==':' && *old_owner && !*new_owner) authorization_cache_forget(cache,name);
}
static void bus_closed(GDBusConnection *bus,gboolean remote,GError *error,gpointer data) {
    (void)bus; (void)remote; (void)error;
    AuthorizationCache *cache=data; g_hash_table_remove_all(cache->clients);
}
AuthorizationCache *authorization_cache_new(GDBusConnection *bus) {
    AuthorizationCache *cache=g_new0(AuthorizationCache,1); cache->references=1;
    cache->bus=g_object_ref(bus);
    cache->clients=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,NULL);
    cache->subscription=g_dbus_connection_signal_subscribe(bus,"org.freedesktop.DBus",
        "org.freedesktop.DBus","NameOwnerChanged","/org/freedesktop/DBus",NULL,
        G_DBUS_SIGNAL_FLAGS_NONE,owner_changed,cache_ref(cache),cache_unref);
    cache->closed_handler=g_signal_connect(bus,"closed",G_CALLBACK(bus_closed),cache);
    return cache;
}
void authorization_cache_free(AuthorizationCache *cache) {
    if (!cache) return;
    cache->closing=TRUE;
    g_signal_handler_disconnect(cache->bus,cache->closed_handler);
    g_hash_table_remove_all(cache->clients);
    g_dbus_connection_signal_unsubscribe(cache->bus,cache->subscription);
    /* The subscription keeps the object alive until queued callbacks drain. */
    cache_unref(cache);
}
gboolean authorization_cache_track(AuthorizationCache *cache,const char *sender) {
    if (!usable(cache,sender)) return FALSE;
    if (g_hash_table_contains(cache->clients,sender)) return TRUE;
    /* Resolve through the trusted bus before starting a potentially long Polkit
     * interaction. The owner-change subscription revokes the entry on exit. */
    g_autoptr(GError) error=NULL;
    g_autoptr(GVariant) reply=g_dbus_connection_call_sync(cache->bus,"org.freedesktop.DBus",
        "/org/freedesktop/DBus","org.freedesktop.DBus","NameHasOwner",g_variant_new("(s)",sender),
        G_VARIANT_TYPE("(b)"),G_DBUS_CALL_FLAGS_NONE,2000,NULL,&error);
    if (!reply) {
        g_message("authorization-cache cannot track caller=%s error=%s",sender,error->message); return FALSE;
    }
    gboolean present=FALSE; g_variant_get(reply,"(b)",&present);
    if (!present) return FALSE;
    g_hash_table_insert(cache->clients,g_strdup(sender),AUTH_PENDING); return TRUE;
}
gboolean authorization_cache_contains(AuthorizationCache *cache,const char *sender) {
    return usable(cache,sender) && g_hash_table_lookup(cache->clients,sender)==AUTH_GRANTED;
}
gboolean authorization_cache_grant(AuthorizationCache *cache,const char *sender) {
    if (!usable(cache,sender) || !g_hash_table_contains(cache->clients,sender)) return FALSE;
    g_hash_table_replace(cache->clients,g_strdup(sender),AUTH_GRANTED);
    g_message("authorization-cache granted caller=%s lifetime=connection",sender); return TRUE;
}
