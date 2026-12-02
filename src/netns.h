#pragma once
#include "policy.h"
#include "observe.h"
#include <json-glib/json-glib.h>

gboolean netns_apply(Policy *p,const Uplink *u,const char *key,gboolean direct,GPtrArray *addresses,GPtrArray **changed,char **warning,GError **error);
gboolean netns_cleanup(GError **error);
gboolean netns_forget(const char *key,GError **error);
gboolean netns_service_settings(const char *profile,const char *service,gboolean enabled,GError **error);
GVariant *netns_service_status(JsonParser *state);
JsonParser *netns_state(void);
GHashTable *netns_applied_modes(JsonParser *state);
guint netns_pending_count(GHashTable *selected,GHashTable *applied);
void netns_observer_aliases(JsonParser *state,Observer *observer);
GVariant *netns_routes(JsonParser *state,GVariant *routes);
