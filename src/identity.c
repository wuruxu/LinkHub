#include "identity.h"
#include <string.h>

typedef struct { char *name,*source; } Vendor;
struct VendorDb { GHashTable *prefixes; };
static void vendor_free(gpointer data) {
    Vendor *v=data; g_free(v->name); g_free(v->source); g_free(v);
}
VendorDb *vendor_db_new(void) {
    VendorDb *db=g_new0(VendorDb,1);
    db->prefixes=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,vendor_free); return db;
}
void vendor_db_free(VendorDb *db) {
    if (!db) return;
    g_hash_table_unref(db->prefixes); g_free(db);
}
static gboolean clean_text(const char *s) {
    if (!s || !*s || strlen(s)>256 || !g_utf8_validate(s,-1,NULL)) return FALSE;
    for (const char *p=s;*p;p=g_utf8_next_char(p)) if (g_unichar_iscntrl(g_utf8_get_char(p))) return FALSE;
    return TRUE;
}
static gboolean prefix_valid(const char *s,guint length) {
    if (!s || strlen(s)!=length) return FALSE;
    for (;*s;s++) if (!g_ascii_isxdigit(*s)) return FALSE;
    return TRUE;
}
/* Only the first three CSV columns are needed. Quoted commas and doubled
 * quotes are supported; malformed or multiline names are skipped. */
static char *csv_field(const char **cursor) {
    const char *p=*cursor;
    g_autoptr(GString) out=g_string_new(NULL);
    if (*p=='"') {
        p++; gboolean closed=FALSE;
        while (*p) {
            if (*p=='"') {
                if (p[1]=='"') { g_string_append_c(out,'"'); p+=2; }
                else { p++; closed=TRUE; break; }
            } else g_string_append_c(out,*p++);
            if (out->len>1024) return NULL;
        }
        if (!closed) return NULL;
        while (*p==' ' || *p=='\t') p++;
        if (*p && *p!=',' && *p!='\r') return NULL;
    } else {
        while (*p && *p!=',' && *p!='\r') {
            if (*p=='"' || out->len>1024) return NULL;
            g_string_append_c(out,*p++);
        }
    }
    *cursor=*p==',' ? p+1:NULL;
    return g_strdup(g_strstrip(out->str));
}
guint vendor_db_add_csv(VendorDb *db,const char *text) {
    g_auto(GStrv) lines=g_strsplit(text ?: "","\n",-1); guint added=0;
    for (guint i=0;lines[i];i++) {
        const char *p=lines[i]; if (strlen(p)>16384) continue;
        g_autofree char *registry=csv_field(&p);
        if (!registry || !p) continue;
        guint length=!strcmp(registry,"MA-L") ? 6:(!strcmp(registry,"MA-M") ? 7:(!strcmp(registry,"MA-S") || !strcmp(registry,"IAB") ? 9:0));
        if (!length) continue;
        g_autofree char *assignment=csv_field(&p);
        if (!assignment || !p || !prefix_valid(assignment,length)) continue;
        g_autofree char *name=csv_field(&p);
        if (!clean_text(name)) continue;
        Vendor *v=g_new0(Vendor,1); v->name=g_strdup(name); v->source=g_strdup_printf("IEEE %s",registry);
        g_hash_table_replace(db->prefixes,g_ascii_strup(assignment,-1),v); added++;
    }
    return added;
}
guint vendor_db_add_nmap(VendorDb *db,const char *text) {
    g_auto(GStrv) lines=g_strsplit(text ?: "","\n",-1); guint added=0;
    for (guint i=0;lines[i];i++) {
        char *p=g_strstrip(lines[i]); if (*p=='#' || strlen(p)<8) continue;
        char *end=p; while (*end && !g_ascii_isspace(*end)) end++;
        if (!*end) continue;
        *end++=0; char *name=g_strstrip(end);
        if (!prefix_valid(p,6) || !clean_text(name)) continue;
        g_autofree char *key=g_ascii_strup(p,-1);
        if (g_hash_table_contains(db->prefixes,key)) continue; /* IEEE wins. */
        Vendor *v=g_new0(Vendor,1); v->name=g_strdup(name); v->source=g_strdup("Nmap OUI");
        g_hash_table_insert(db->prefixes,g_strdup(key),v); added++;
    }
    return added;
}
static gboolean mac_hardware(const char *mac) {
    if (!valid_mac(mac)) return FALSE;
    guint octet=g_ascii_strtoull(mac,NULL,16);
    if (octet&3) return FALSE; /* Multicast and local addresses have no reliable OUI. */
    return strcmp(mac,"00:00:00:00:00:00")!=0;
}
const char *vendor_db_lookup(const VendorDb *db,const char *mac,const char **prefix,const char **source) {
    if (prefix) *prefix=NULL;
    if (source) *source=NULL;
    if (!db || !mac_hardware(mac)) return NULL;
    char hex[13]; guint pos=0;
    for (const char *p=mac;*p;p++) if (*p!=':') hex[pos++]=g_ascii_toupper(*p);
    hex[12]=0;
    const guint lengths[]={9,7,6};
    for (guint i=0;i<G_N_ELEMENTS(lengths);i++) {
        char key[13]; memcpy(key,hex,lengths[i]); key[lengths[i]]=0;
        gpointer stored=NULL,value=NULL;
        if (g_hash_table_lookup_extended(db->prefixes,key,&stored,&value)) {
            Vendor *v=value; if (prefix) *prefix=stored; if (source) *source=v->source;
            return v->name;
        }
    }
    return NULL;
}
static gboolean token(const char *name,const char *word) {
    const char *p=name; gsize length=strlen(word);
    while ((p=strstr(p,word))) {
        if ((p==name || !g_ascii_isalnum(p[-1])) && !g_ascii_isalnum(p[length])) return TRUE;
        p++;
    }
    return FALSE;
}
static gboolean windows_default_name(const char *name) {
    const char *suffix=g_str_has_prefix(name,"desktop-") ? name+8:(g_str_has_prefix(name,"laptop-") ? name+7:NULL);
    if (!suffix) return FALSE;
    if (strlen(suffix)==13 && g_str_has_suffix(suffix,".local")) { /* Seven-character generated name plus .local. */
        for (guint i=0;i<7;i++) if (!g_ascii_isalnum(suffix[i])) return FALSE;
        return TRUE;
    }
    if (strlen(suffix)!=7) return FALSE;
    for (;*suffix;suffix++) if (!g_ascii_isalnum(*suffix)) return FALSE;
    return TRUE;
}
static gboolean apple_vendor(const char *vendor) {
    const char *names[]={"Apple, Inc.","Apple Inc.","Apple Computer, Inc.","Apple",NULL};
    for (guint i=0;vendor && names[i];i++) if (!g_ascii_strcasecmp(vendor,names[i])) return TRUE;
    return FALSE;
}
static gboolean pixel_name(const char *name) {
    /* Match model-shaped names, not Pixelbook, Pixel Watch or a generic "pixel". */
    return g_regex_match_simple("(^|[^a-z0-9])pixel[- ](?:[1-9][0-9]?(?:a)?(?:[- ](?:xl|pro|fold)){0,2}|fold|tablet)(?=$|[^a-z0-9])",
                                name,G_REGEX_OPTIMIZE,0);
}
void client_identify(Client *c,const VendorDb *db) {
    g_clear_pointer(&c->vendor,g_free); g_clear_pointer(&c->identity_reason,g_free);
    c->device_kind=DEVICE_UNKNOWN;
    c->mac_local=valid_mac(c->mac) && (g_ascii_strtoull(c->mac,NULL,16)&3)==2;
    g_autoptr(GString) reason=g_string_new(NULL);
    const char *prefix=NULL,*source=NULL;
    const char *vendor=vendor_db_lookup(db,c->mac,&prefix,&source);
    if (vendor) {
        c->vendor=g_strdup(vendor);
        g_string_append_printf(reason,"%s 前缀 %s/%u 登记为 %s。",source,prefix,(guint)strlen(prefix)*4,vendor);
    } else if (c->mac_local) g_string_append(reason,"本地管理 MAC，可能随机或手工设置；不能可靠查询网卡厂商。");
    else if (!mac_hardware(c->mac)) g_string_append(reason,"无有效的全局单播 MAC，无法查询厂商。");
    else if (!db || !g_hash_table_size(db->prefixes)) g_string_append(reason,"未找到可用的本机厂商数据库。");
    else g_string_append(reason,"本机厂商数据库未匹配该 MAC 前缀。");
    const char *name_source=c->name_source==NAME_DHCP ? "DHCP 主机名":(c->name_source==NAME_MDNS ? "mDNS 主机名":"设备名称");
    g_autofree char *name=c->name && strlen(c->name)<=253 && g_utf8_validate(c->name,-1,NULL) ? g_utf8_casefold(c->name,-1):g_strdup("");
    gboolean apple=token(name,"iphone") || token(name,"ipad") || token(name,"macbook") || token(name,"macbookpro") || token(name,"macbookair") || token(name,"imac");
    gboolean windows=token(name,"windows") || token(name,"win10") || token(name,"win11") || windows_default_name(name);
    gboolean android=token(name,"android") || pixel_name(name);
    guint hints=apple+windows+android;
    if (hints>1) g_string_append_printf(reason,"%s 同时包含多种平台线索，类型保持未知。",name_source);
    else if (hints==1) {
        c->device_kind=apple ? DEVICE_APPLE:(windows ? DEVICE_WINDOWS:DEVICE_ANDROID);
        g_string_append_printf(reason,"%s含有%s线索；名称可修改，仅作推测。",name_source,apple ? "苹果设备":(windows ? "Windows":"Android"));
    } else if (apple_vendor(vendor)) {
        c->device_kind=DEVICE_APPLE;
        g_string_append(reason,"仅据 Apple 厂商登记推测苹果硬件，不能区分 iPhone、iPad、Mac 或确认操作系统。");
    } else g_string_append(reason,"网卡厂商不能确定操作系统；没有足够的平台名称线索。");
    c->identity_reason=g_string_free(g_steal_pointer(&reason),FALSE);
}
static VendorDb *system_database(void) {
    static gsize initialized;
    static VendorDb *db;
    if (g_once_init_enter(&initialized)) {
        db=vendor_db_new();
        const char *files[]={"oui.csv","mam.csv","oui36.csv","iab.csv"};
        const char *directories[]={"/usr/share/ieee-data","/var/lib/ieee-data"};
        for (guint i=0;i<G_N_ELEMENTS(files);i++) for (guint j=0;j<G_N_ELEMENTS(directories);j++) {
            g_autofree char *path=g_build_filename(directories[j],files[i],NULL),*text=NULL;
            gsize size=0;
            if (g_file_get_contents(path,&text,&size,NULL) && size<=32*1024*1024 && vendor_db_add_csv(db,text)) break;
        }
        g_autofree char *nmap=NULL; gsize size=0;
        if (g_file_get_contents("/usr/share/nmap/nmap-mac-prefixes",&nmap,&size,NULL) && size<=32*1024*1024) vendor_db_add_nmap(db,nmap);
        g_once_init_leave(&initialized,1);
    }
    return db;
}
void clients_add_identity(GPtrArray *clients) {
    if (!clients || !clients->len) return;
    VendorDb *db=system_database();
    for (guint i=0;i<clients->len;i++) client_identify(clients->pdata[i],db);
}
