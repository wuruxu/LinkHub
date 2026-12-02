#pragma once
#include "nmctl.h"
GHashTable *selections_load(const char *path,GError **error);
gboolean selections_save(const char *path,GHashTable *modes,GError **error);
gboolean selection_client_present(GPtrArray *clients,const char *mac);
GVariant *selections_offline(GHashTable *modes,GPtrArray *shares);
char *interface_preference_load(const char *path,const char *group,const char *fallback,GError **error);
gboolean interface_preference_save(const char *path,const char *group,const char *iface,GError **error);
