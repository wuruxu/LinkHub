#pragma once
#include "policy.h"

#define OBSERVE_TABLE "nmctl_observe"
#define OBSERVE_TTL (30 * G_USEC_PER_SEC)
typedef struct Observer Observer;
/* Metadata only: no payload, URLs, or packet/connection mark changes. */
typedef struct {
    char flow[192], device[64], ingress[32], egress[32];
    int family;
    gboolean reply, entry;
} ObservedPacket;
Observer *observer_new(PolicyRunner runner, gpointer data, const char *journal);
gboolean observer_cleanup(Observer *o, GError **error);
void observer_free(Observer *o);
gboolean observer_update(Observer *o, GPtrArray *clients, const char *physical,
                         const char *vpn, const char *exception, guint64 epoch,
                         const char *network, GError **error);
GVariant *observer_snapshot(Observer *o, GPtrArray *clients, gint64 now);
guint64 observer_serial(Observer *o);
/* Also used by deterministic tests of evidence ordering, mixing and expiry. */
void observer_record(Observer *o, const ObservedPacket *p, gint64 now);
void observer_gap(Observer *o, gint64 now);
/* Alias namespace uplinks back to the physical client identity. */
void observer_alias(Observer *o,const char *alias,const char *device);
void observer_forget_device(Observer *o,const char *device,gint64 now);
void observer_unavailable(Observer *o,const char *reason);
gboolean observed_public_address(const char *address);
