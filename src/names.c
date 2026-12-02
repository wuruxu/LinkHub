#include "nmctl.h"
#include <net/if.h>
#include <string.h>

/* Each process has a bounded cache; interface and MAC prevent reuse across peers. */
typedef struct { char *name; gint64 expires; } NameCache;
static GMutex cache_lock;
static GHashTable *cache;
static void cache_free(gpointer data) { NameCache *c=data; g_free(c->name); g_free(c); }
char *device_display_name(const char *discovered) {
    return g_strdup(discovered && *discovered ? discovered : "未命名设备");
}
char *mdns_name_from_reply(GVariant *reply,int index,const char *address) {
    if (!reply || !g_variant_is_of_type(reply,G_VARIANT_TYPE("(iiissu)"))) return NULL;
    int iface,protocol,aprotocol; const char *ip,*name; guint flags;
    g_variant_get(reply,"(iii&s&su)",&iface,&protocol,&aprotocol,&ip,&name,&flags);
    (void)flags; (void)protocol;
    g_autoptr(GInetAddress) expected=g_inet_address_new_from_string(address);
    g_autoptr(GInetAddress) actual=g_inet_address_new_from_string(ip);
    if (iface!=index || !expected || !actual || !g_inet_address_equal(expected,actual) ||
        aprotocol!=(g_inet_address_get_family(expected)==G_SOCKET_FAMILY_IPV4 ? 0:1) ||
        !*name || strlen(name)>253 || !g_utf8_validate(name,-1,NULL)) return NULL;
    for (const char *p=name;*p;p=g_utf8_next_char(p)) if (g_unichar_iscntrl(g_utf8_get_char(p))) return NULL;
    return g_strdup(name);
}
typedef struct Batch Batch;
typedef struct { Batch *batch; Client *client; char *key,*address; int index; } Query;
struct Batch { GMainLoop *loop; GCancellable *cancel; GPtrArray *queries; guint pending; };
static void query_free(gpointer data) { Query *q=data; g_free(q->key); g_free(q->address); g_free(q); }
static void remember(Query *q,char *name) {
    NameCache *entry=g_new0(NameCache,1); entry->name=name;
    entry->expires=g_get_monotonic_time()+(name ? 300:30)*G_USEC_PER_SEC;
    if (name && !q->client->name) { q->client->name=g_strdup(name); q->client->name_source=NAME_MDNS; }
    g_hash_table_replace(cache,g_strdup(q->key),entry);
}
static void resolved(GObject *source,GAsyncResult *result,gpointer data) {
    Query *q=data; GError *error=NULL;
    g_autoptr(GVariant) reply=g_dbus_connection_call_finish(G_DBUS_CONNECTION(source),result,&error);
    remember(q,mdns_name_from_reply(reply,q->index,q->address));
    g_clear_error(&error);
    if (--q->batch->pending==0) g_main_loop_quit(q->batch->loop);
}
static void bus_ready(GObject *source,GAsyncResult *result,gpointer data) {
    (void)source; Batch *b=data; GError *error=NULL;
    g_autoptr(GDBusConnection) bus=g_bus_get_finish(result,&error);
    if (!bus || g_cancellable_is_cancelled(b->cancel)) {
        for (guint i=0;i<b->queries->len;i++) remember(b->queries->pdata[i],NULL);
        g_clear_error(&error); g_main_loop_quit(b->loop); return;
    }
    b->pending=b->queries->len;
    for (guint i=0;i<b->queries->len;i++) {
        Query *q=b->queries->pdata[i];
        /* AVAHI_LOOKUP_USE_MULTICAST = 2: no unicast DNS/VPN reverse lookup. */
        g_dbus_connection_call(bus,"org.freedesktop.Avahi","/","org.freedesktop.Avahi.Server","ResolveAddress",
            g_variant_new("(iisu)",q->index,-1,q->address,2u),G_VARIANT_TYPE("(iiissu)"),
            G_DBUS_CALL_FLAGS_NO_AUTO_START,1200,b->cancel,resolved,q);
    }
}
static gboolean expired(gpointer data) { g_cancellable_cancel(((Batch*)data)->cancel); return G_SOURCE_REMOVE; }
/* Called only by existing scan workers (or the synchronous CLI probe). All queries
 * run concurrently on a private context, with a 1.5-second total batch deadline. */
void clients_add_mdns(GPtrArray *clients) {
    g_mutex_lock(&cache_lock);
    if (!cache) cache=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,cache_free);
    gint64 now=g_get_monotonic_time();
    GHashTableIter it; gpointer value; g_hash_table_iter_init(&it,cache);
    while (g_hash_table_iter_next(&it,NULL,&value)) if (((NameCache*)value)->expires<=now) g_hash_table_iter_remove(&it);
    if (g_hash_table_size(cache)>2048) g_hash_table_remove_all(cache);
    Batch b={.queries=g_ptr_array_new_with_free_func(query_free)};
    for (guint i=0;i<clients->len;i++) {
        Client *c=clients->pdata[i];
        if (c->name && *c->name) continue; /* DHCP always wins, including over cached mDNS. */
        g_clear_pointer(&c->name,g_free);
        int index=if_nametoindex(c->iface); if (index<=0) continue;
        g_auto(GStrv) addresses=g_strsplit(c->addresses ?: "",", ",-1);
        Query *candidate=NULL;
        for (guint j=0;addresses[j];j++) {
            if (!valid_host_address(addresses[j])) continue;
            g_autofree char *key=g_strdup_printf("%s/%d/%s/%s",c->iface,index,c->mac,addresses[j]);
            NameCache *entry=g_hash_table_lookup(cache,key);
            if (entry && entry->name) { c->name=g_strdup(entry->name); c->name_source=NAME_MDNS; break; }
            if (!entry && !candidate && b.queries->len<16) {
                candidate=g_new0(Query,1); candidate->batch=&b; candidate->client=c;
                candidate->index=index; candidate->key=g_strdup(key); candidate->address=g_strdup(addresses[j]);
            }
        }
        if (candidate) { if (c->name) query_free(candidate); else g_ptr_array_add(b.queries,candidate); }
    }
    if (b.queries->len) {
        GMainContext *context=g_main_context_new(); g_main_context_push_thread_default(context);
        b.loop=g_main_loop_new(context,FALSE); b.cancel=g_cancellable_new();
        GSource *timer=g_timeout_source_new(1500); g_source_set_callback(timer,expired,&b,NULL); g_source_attach(timer,context);
        g_bus_get(G_BUS_TYPE_SYSTEM,b.cancel,bus_ready,&b); g_main_loop_run(b.loop);
        g_source_destroy(timer); g_source_unref(timer); g_object_unref(b.cancel); g_main_loop_unref(b.loop);
        g_main_context_pop_thread_default(context); g_main_context_unref(context);
    }
    g_ptr_array_unref(b.queries); g_mutex_unlock(&cache_lock);
}
