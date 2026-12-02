#pragma once
#include "policy.h"
#define ACCOUNTING_TABLE "nmctl_accounting"
typedef struct {
    PolicyRunner runner;
    gpointer runner_data;
    const char *journal;
    gboolean owned;
    gint64 generation;
    GHashTable *keys;
    char *rules;
} Accounting;
char *accounting_counter_name(const Client *c, gboolean upload);
char *accounting_rules(GPtrArray *clients,GError **error);
gboolean accounting_parse(const char *json,GPtrArray *clients,GError **error);
gboolean accounting_update(Accounting *a,GPtrArray *clients,GError **error);
gboolean accounting_cleanup(Accounting *a,GError **error);
gboolean accounting_recover(Accounting *a,GError **error);
void accounting_clear(Accounting *a);
