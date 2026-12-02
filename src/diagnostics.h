#pragma once
#include <glib.h>
gboolean diagnostics_init(const char *path,gsize limit,GError **error);
gboolean diagnostics_redirect_stdio(GError **error);
