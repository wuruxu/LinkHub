#pragma once
#include <gio/gio.h>
/* Old daemons only provide Mode (prediction); that must never color a badge. */
const char *status_observed_mode(GVariant *route,gint64 now);
const char *status_mode_label(const char *mode);
gboolean status_exit_verified(GVariant *exit,gint64 now);
gboolean status_device_exit_verified(GVariant *route,GVariant *exit4,GVariant *exit6,gint64 now);
