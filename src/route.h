#pragma once
#include "policy.h"
/* A read-only routing preview, never a connectivity or public-IP assertion. */
GVariant *route_states_read(PolicyRunner runner,gpointer data,GPtrArray *clients,
                           const char *physical,const char *vpn);
GVariant *route_states_read_filtered(PolicyRunner runner,gpointer data,GPtrArray *clients,
                                    const char *physical,const char *vpn,GHashTable *managed);
/* UI actions now use observed evidence; unknown offers both choices. */
const char *route_action_label(const char *mode,gboolean direct);
