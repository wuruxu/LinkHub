#pragma once
#include "nmctl.h"

typedef struct VendorDb VendorDb;
VendorDb *vendor_db_new(void);
void vendor_db_free(VendorDb *db);
/* Local IEEE CSV (MA-L/MA-M/MA-S/IAB) and Nmap prefix data. */
guint vendor_db_add_csv(VendorDb *db,const char *text);
guint vendor_db_add_nmap(VendorDb *db,const char *text);
const char *vendor_db_lookup(const VendorDb *db,const char *mac,const char **prefix,const char **source);
void client_identify(Client *client,const VendorDb *db);
void clients_add_identity(GPtrArray *clients);
