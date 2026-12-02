#pragma once
#include <gio/gio.h>
#define EXIT_PROBE_TTL (20 * G_USEC_PER_SEC)
typedef struct {
    gboolean ok;
    int family;
    gint64 at;
    char *ip, *detail;
} ExitProbe;
void exit_probe_clear(ExitProbe *p);
gboolean exit_probe_check_dns(const char *iface,const char *dns,GError **error);
void exit_probe_run(ExitProbe *p,const char *iface,const char *dns,int family);
gboolean exit_probe_parse(ExitProbe *p,const char *json,int family,GError **error);
GVariant *exit_probe_variant(const ExitProbe *p,gint64 now);
/* DNS decoder is separately tested with malformed/truncated replies. */
char *exit_probe_dns_answer(const guint8 *data,gsize length,guint16 id,int family,GError **error);
