#pragma once
#include <gio/gio.h>

/* Confined to the daemon's main context. Grants belong to authenticated D-Bus
 * unique names, never user-provided identities or a persistent username list. */
typedef struct AuthorizationCache AuthorizationCache;
AuthorizationCache *authorization_cache_new(GDBusConnection *bus);
void authorization_cache_free(AuthorizationCache *cache);
gboolean authorization_cache_track(AuthorizationCache *cache,const char *sender);
gboolean authorization_cache_contains(AuthorizationCache *cache,const char *sender);
/* Only call after Polkit has authorized this exact sender. A disconnected or
 * forgotten pending request cannot recreate a grant through a late callback. */
gboolean authorization_cache_grant(AuthorizationCache *cache,const char *sender);
void authorization_cache_forget(AuthorizationCache *cache,const char *sender);
