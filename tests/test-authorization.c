#include "authorization.h"

typedef struct {
    GTestDBus *bus;
    GDBusConnection *server,*first,*second;
    AuthorizationCache *cache;
} Fixture;
static GDBusConnection *connect_bus(GTestDBus *bus) {
    GError *error=NULL;
    GDBusConnection *connection=g_dbus_connection_new_for_address_sync(g_test_dbus_get_bus_address(bus),
        G_DBUS_CONNECTION_FLAGS_AUTHENTICATION_CLIENT|G_DBUS_CONNECTION_FLAGS_MESSAGE_BUS_CONNECTION,NULL,NULL,&error);
    g_assert_no_error(error); g_assert_nonnull(connection);
    g_dbus_connection_set_exit_on_close(connection,FALSE); return connection;
}
static void close_bus(GDBusConnection **connection) {
    if (!*connection) return;
    GError *error=NULL;
    if (!g_dbus_connection_is_closed(*connection)) {
        g_assert_true(g_dbus_connection_close_sync(*connection,NULL,&error)); g_assert_no_error(error);
    }
    g_clear_object(connection);
}
static void setup(Fixture *f,gconstpointer data) {
    (void)data;
    f->bus=g_test_dbus_new(G_TEST_DBUS_NONE); g_test_dbus_up(f->bus);
    f->server=connect_bus(f->bus); f->cache=authorization_cache_new(f->server);
    f->first=connect_bus(f->bus); f->second=connect_bus(f->bus);
}
static void teardown(Fixture *f,gconstpointer data) {
    (void)data;
    close_bus(&f->first); close_bus(&f->second);
    authorization_cache_free(f->cache); close_bus(&f->server);
    while (g_main_context_iteration(NULL,FALSE)) {}
    g_test_dbus_down(f->bus); g_object_unref(f->bus);
}
static void wait_revoked(AuthorizationCache *cache,const char *name) {
    gint64 deadline=g_get_monotonic_time()+3*G_USEC_PER_SEC;
    while (authorization_cache_contains(cache,name) && g_get_monotonic_time()<deadline) {
        while (g_main_context_iteration(NULL,FALSE)) {}
        g_usleep(1000);
    }
    g_assert_false(authorization_cache_contains(cache,name));
}
static void scope(Fixture *f,gconstpointer data) {
    (void)data;
    const char *first=g_dbus_connection_get_unique_name(f->first),*second=g_dbus_connection_get_unique_name(f->second);
    g_assert_false(authorization_cache_contains(f->cache,first));
    g_assert_false(authorization_cache_grant(f->cache,first)); /* No pending Polkit request. */
    g_assert_false(authorization_cache_track(f->cache,NULL));
    g_assert_false(authorization_cache_track(f->cache,"org.nmctl.Daemon")); /* Only real unique names. */
    g_assert_false(authorization_cache_track(f->cache,":999.999")); /* No such owner. */
    g_assert_true(authorization_cache_track(f->cache,first));
    g_assert_false(authorization_cache_contains(f->cache,first)); /* Pending is not authorized. */
    authorization_cache_forget(f->cache,first); /* Denied/cancelled authentication. */
    g_assert_false(authorization_cache_contains(f->cache,first));
    g_assert_false(authorization_cache_grant(f->cache,first)); /* A late callback cannot restore it. */
    g_assert_true(authorization_cache_track(f->cache,first));
    g_assert_true(authorization_cache_grant(f->cache,first)); /* Represents a positive Polkit result. */
    for (guint i=0;i<10;i++) {
        g_assert_true(authorization_cache_contains(f->cache,first));
        g_assert_true(authorization_cache_track(f->cache,first)); /* Must not reset a valid grant. */
    }
    g_assert_false(authorization_cache_contains(f->cache,second)); /* Same Unix UID, different connection. */
    g_assert_false(authorization_cache_grant(f->cache,second));
}
static void disconnect(Fixture *f,gconstpointer data) {
    (void)data;
    g_autofree char *first=g_strdup(g_dbus_connection_get_unique_name(f->first));
    const char *second=g_dbus_connection_get_unique_name(f->second);
    g_assert_true(authorization_cache_track(f->cache,first)); g_assert_true(authorization_cache_grant(f->cache,first));
    g_assert_true(authorization_cache_track(f->cache,second)); g_assert_true(authorization_cache_grant(f->cache,second));
    close_bus(&f->first); wait_revoked(f->cache,first);
    g_assert_true(authorization_cache_contains(f->cache,second));
    g_assert_false(authorization_cache_track(f->cache,first));
    g_assert_false(authorization_cache_grant(f->cache,first));
    f->first=connect_bus(f->bus);
    const char *reopened=g_dbus_connection_get_unique_name(f->first);
    g_assert_cmpstr(reopened,!=,first); g_assert_false(authorization_cache_contains(f->cache,reopened));
}
static void reset(Fixture *f,gconstpointer data) {
    (void)data;
    const char *first=g_dbus_connection_get_unique_name(f->first);
    g_assert_true(authorization_cache_track(f->cache,first)); g_assert_true(authorization_cache_grant(f->cache,first));
    authorization_cache_free(f->cache); /* Simulate a daemon restart; no persistent grants. */
    f->cache=authorization_cache_new(f->server);
    g_assert_false(authorization_cache_contains(f->cache,first));
    g_assert_true(authorization_cache_track(f->cache,first)); g_assert_true(authorization_cache_grant(f->cache,first));
    GError *error=NULL;
    g_assert_true(g_dbus_connection_close_sync(f->server,NULL,&error)); g_assert_no_error(error);
    g_assert_false(authorization_cache_contains(f->cache,first));
    g_assert_false(authorization_cache_track(f->cache,first));
    g_assert_false(authorization_cache_grant(f->cache,first));
}
int main(int argc,char **argv) {
    g_test_init(&argc,&argv,NULL);
    g_test_add("/authorization/scope",Fixture,NULL,setup,scope,teardown);
    g_test_add("/authorization/disconnect",Fixture,NULL,setup,disconnect,teardown);
    g_test_add("/authorization/reset",Fixture,NULL,setup,reset,teardown);
    return g_test_run();
}
