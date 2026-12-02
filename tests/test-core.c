#include "selections.h"
#include "nmctl.h"
#include "policy.h"
#include "accounting.h"
#include "route.h"
#include "identity.h"
#include <linux/neighbour.h>
#include <glib/gstdio.h>
#include <string.h>

static Uplink *fixture(void) {
    Uplink *u=g_new0(Uplink,1); u->iface=g_strdup("enp2s0"); u->gateway4=g_strdup("192.168.1.1");
    u->routes4=g_ptr_array_new_with_free_func(g_free); u->routes6=g_ptr_array_new_with_free_func(g_free);
    g_ptr_array_add(u->routes4,g_strdup("192.168.1.0/24 dev enp2s0"));
    g_ptr_array_add(u->routes4,g_strdup("10.42.0.0/24 dev wlp3s0")); return u;
}
static GHashTable *clients(void) {
    GHashTable *h=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,NULL);
    g_hash_table_add(h,g_strdup("wlp3s0/68:3e:26:9d:c5:b5")); return h;
}
static void validation(void) {
    g_assert_true(valid_iface("wlp3s0")); g_assert_true(valid_iface("enp2s0.10"));
    g_assert_false(valid_iface("a\"; flush ruleset")); g_assert_false(valid_iface(""));
    g_assert_true(valid_mac("68:3e:26:9d:c5:b5")); g_assert_false(valid_mac("68:3e:26:9d:c5:b5\n"));
    g_assert_false(valid_mac(NULL));
    g_autofree char *v4=network_prefix("192.168.42.7",24),*v6=network_prefix("2001:db8:42::abcd",64);
    g_assert_cmpstr(v4,==,"192.168.42.0/24"); g_assert_cmpstr(v6,==,"2001:db8:42::/64");
    g_assert_null(network_prefix("1.2.3.4",33));
}
static void scripts(void) {
    Uplink *u=fixture(); GHashTable *h=clients(); GError *e=NULL;
    g_autofree char *nft=policy_nft_script(u,h,FALSE,&e);
    g_assert_no_error(e); g_assert_nonnull(strstr(nft,"\"wlp3s0\" . 68:3e:26:9d:c5:b5"));
    g_assert_nonnull(strstr(nft,"ct mark set 0x00000f41 meta mark set 0x6d6f6c65"));
    g_assert_nonnull(strstr(nft,"@managed meta nfproto ipv6 counter reject"));
    g_assert_nonnull(strstr(nft,"udp dport 53 dnat ip to 192.168.1.1"));
    g_assert_null(strstr(nft,"flush ruleset"));
    g_autofree char *v4=policy_route_script(u,4),*v6=policy_route_script(u,6);
    g_assert_nonnull(strstr(v4,"via 192.168.1.1 dev enp2s0"));
    g_assert_nonnull(strstr(v4,"10.42.0.0/24 dev wlp3s0"));
    g_assert_nonnull(strstr(v6,"unreachable default")); g_assert_null(strstr(v6,"via"));
    u->gateway6=g_strdup("fe80::1");
    g_autofree char *dual=policy_route_script(u,6); g_assert_null(strstr(dual,"via"));
    g_hash_table_add(h,g_strdup("bad\"/68:3e:26:9d:c5:b5"));
    char *invalid=policy_nft_script(u,h,TRUE,&e); g_assert_null(invalid); g_assert_error(e,G_IO_ERROR,G_IO_ERROR_INVALID_ARGUMENT); g_clear_error(&e);
    g_hash_table_unref(h); uplink_free(u);
}


static void empty_policy_sets(void) {
    Uplink *u=fixture(); Policy p={.vpn_up=TRUE};
    for (guint mode=0;mode<4;mode++) {
        GError *e=NULL; GHashTable *h=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,NULL);
        if (mode==0 || mode==2) g_hash_table_insert(h,g_strdup("wlp3s0/68:3e:26:9d:c5:b5"),GINT_TO_POINTER(1));
        if (mode==1 || mode==2) g_hash_table_insert(h,g_strdup("wlp3s0/02:11:22:33:44:55"),POLICY_MODE_VPN);
        g_autofree char *script=policy_mode_script(&p,u,h,FALSE,&e);
        g_assert_no_error(e); g_assert_nonnull(script);
        /* nft rejects an explicit empty initializer. Keep the typed set itself
         * because both direct and VPN rules reference it even when empty. */
        g_assert_false(g_regex_match_simple("elements\\s*=\\s*\\{\\s*\\}",script,0,0));
        if (mode==0 || mode==3) g_assert_nonnull(strstr(script,"set vpn { type ifname . ether_addr; }"));
        if (mode==1 || mode==3) g_assert_nonnull(strstr(script,"set direct { type ifname . ether_addr; }"));
        if (mode==3) g_assert_nonnull(strstr(script,"set managed { type ifname . ether_addr; }"));
        if (mode==0 || mode==2) g_assert_nonnull(strstr(script,"set direct { type ifname . ether_addr; elements = { \"wlp3s0\" . 68:3e:26:9d:c5:b5 }; }"));
        if (mode==1 || mode==2) g_assert_nonnull(strstr(script,"set vpn { type ifname . ether_addr; elements = { \"wlp3s0\" . 02:11:22:33:44:55 }; }"));
        g_hash_table_unref(h);
    }
    uplink_free(u);
}

typedef struct {
    GPtrArray *calls; int fail_at; gboolean table,route4,route6,usb,mullvad;
    GHashTable *rules; const char *collision,*collision6,*links,*vpn_routes,*foreign_routes,*wireguard;
} Fake;
static gboolean fake_run(const char *const *argv,const char *input,char **out,GError **error,gpointer data) {
    Fake *f=data; g_autofree char *command=g_strjoinv(" ",(char**)argv);
    if (!f->rules) f->rules=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,NULL);
    g_ptr_array_add(f->calls,g_strdup_printf("%s\n%s",command,input ?: ""));
    if (out) *out=g_strdup("");
    if ((int)f->calls->len==f->fail_at) {
        g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_FAILED,"injected failure"); return FALSE;
    }
    if (strstr(command,"list tables") && out) { g_free(*out); *out=g_strdup_printf("%s%s%s",f->usb ? "table inet usb_vpn\n":"",f->table ? "table inet nmctl_bypass\n":"",f->mullvad ? "table inet mullvad\n":""); }
    if (strstr(command,"route show") && !strstr(command,"-j") && out) {
        g_free(*out); *out=g_strdup_printf("%s%s%s",f->route4 ? "unreachable default table 42420 metric 42760\n":"",f->route6 ? "unreachable default table 42421 metric 42760\n":"",f->foreign_routes ?: "");
    }
    if (strstr(command,"-batch") && input) {
        g_auto(GStrv) lines=g_strsplit(input,"\n",-1);
        for (guint i=0;lines[i];i++) {
            if (g_str_has_prefix(lines[i],"rule add ")) g_hash_table_add(f->rules,g_strdup(lines[i]+9));
            if (g_str_has_prefix(lines[i],"rule del ")) g_hash_table_remove(f->rules,lines[i]+9);
            if (g_str_has_prefix(lines[i],"route flush")) { if (strstr(lines[i],"42421")) f->route6=FALSE; else f->route4=FALSE; }
            if (g_str_has_prefix(lines[i],"route add") || g_str_has_prefix(lines[i],"route replace")) { if (strstr(lines[i],"42421")) f->route6=TRUE; else f->route4=TRUE; }
        }
    }
    if (strstr(command,"rule show") && out) {
        g_free(*out);
        GString *rules=g_string_new("0: from all lookup local\n32766: from all lookup main\n");
        const char *collision=strstr(command,"-6") ? f->collision6:f->collision;
        if (collision) g_string_append(rules,collision);
        if (strstr(command,"-4")) {
            GHashTableIter it; gpointer key; g_hash_table_iter_init(&it,f->rules);
            while (g_hash_table_iter_next(&it,&key,NULL)) {
                const char *rule=key; char *end=NULL;
                guint64 priority=g_ascii_strtoull(rule+strlen("priority "),&end,10);
                g_string_append_printf(rules,"%" G_GUINT64_FORMAT ": from all%s\n",priority,end);
            }
        }
        *out=g_string_free(rules,FALSE);
    }
    if (strstr(command,"nft -f")) f->table=TRUE;
    if (strstr(command,"delete table")) f->table=FALSE;
    if (strstr(command,"wg show interfaces") && out) { g_free(*out); *out=g_strdup(f->wireguard ?: ""); }
    if (strstr(command,"-j link") && out) { g_free(*out); *out=g_strdup(f->links ?: "[]"); }
    if (strstr(command,"-j -4 route") && out) { g_free(*out); *out=g_strdup(f->vpn_routes ?: "[]"); }
    return TRUE;
}
static void fake_clear(Fake *f) {
    g_ptr_array_unref(f->calls); g_clear_pointer(&f->rules,g_hash_table_unref);
}
static void transactions(void) {
    Uplink *u=fixture(); GHashTable *h=clients(); GError *e=NULL;
    g_autofree char *dir=g_dir_make_tmp("nmctl-test-XXXXXX",&e); g_assert_no_error(e);
    g_autofree char *journal=g_build_filename(dir,"owned",NULL);
    Fake f={.calls=g_ptr_array_new_with_free_func(g_free)};
    Policy p={.runner=fake_run,.runner_data=&f,.journal=journal,.vpn_up=TRUE};
    g_assert_true(policy_apply(&p,u,h,&e)); g_assert_no_error(e);
    g_assert_true(p.owned); g_assert_true(f.table); g_assert_cmpuint(g_hash_table_size(f.rules),==,2);
    guint before=f.calls->len;
    g_assert_true(policy_apply(&p,u,h,&e)); g_assert_cmpuint(f.calls->len,==,before);
    g_hash_table_insert(h,g_strdup("enx00e04c0b4440/02:11:22:33:44:55"),GINT_TO_POINTER(1));
    g_assert_true(policy_apply(&p,u,h,&e)); g_assert_no_error(e);
    g_assert_cmpuint(g_hash_table_size(f.rules),==,4);
    /* Returning from direct retains an explicit VPN selection and separate route table. */
    g_hash_table_replace(h,g_strdup("wlp3s0/68:3e:26:9d:c5:b5"),POLICY_MODE_VPN);
    g_assert_true(policy_apply(&p,u,h,&e)); g_assert_no_error(e);
    g_assert_nonnull(strstr(p.applied,"route add default dev wg0-mullvad metric 10 table 42421"));
    g_assert_nonnull(strstr(p.applied,"@vpn udp dport 53 dnat ip to 10.64.0.1"));
    p.vpn_up=FALSE;
    g_assert_true(policy_apply(&p,u,h,&e));
    g_assert_null(strstr(p.applied,"route add default dev wg0-mullvad"));
    g_assert_null(strstr(p.applied,"@vpn oifname \"wg0-mullvad\" return"));
    g_assert_nonnull(strstr(p.applied,"unreachable default metric 42760 table 42421"));
    /* Recovery works without cached userspace state. */
    g_clear_pointer(&p.applied,g_free); p.owned=FALSE;
    g_assert_true(policy_recover(&p,&e)); g_assert_no_error(e);
    g_assert_false(f.table); g_assert_cmpuint(g_hash_table_size(f.rules),==,0); g_assert_false(f.route4); g_assert_false(f.route6);
    g_assert_false(g_file_test(journal,G_FILE_TEST_EXISTS));
    f.collision="50: from all lookup 99\n";
    g_assert_false(policy_apply(&p,u,h,&e)); g_assert_error(e,G_IO_ERROR,G_IO_ERROR_EXISTS);
    g_assert_nonnull(strstr(e->message,"IPv4"));
    g_assert_nonnull(strstr(e->message,"50: from all lookup 99")); g_clear_error(&e);
    g_assert_false(p.owned); f.collision=NULL;
    f.collision6="90: from all lookup 200\n";
    g_assert_false(policy_apply(&p,u,h,&e)); g_assert_error(e,G_IO_ERROR,G_IO_ERROR_EXISTS);
    g_assert_nonnull(strstr(e->message,"IPv6")); g_assert_nonnull(strstr(e->message,"90: from all lookup 200")); g_clear_error(&e);
    f.collision6=NULL; f.usb=TRUE;
    g_assert_false(policy_apply(&p,u,h,&e)); g_assert_nonnull(strstr(e->message,"usb-vpn")); g_clear_error(&e);
    fake_clear(&f); g_hash_table_unref(h); uplink_free(u); g_rmdir(dir);
}

/* Exact policy rules reported by the user's Mullvad installation. */
static const char mullvad4[]=
    "98: from all lookup 254 suppress_prefixlength 0\n"
    "99: not from all fwmark 0x6d6f6c65 lookup 1836018789\n"
    "220: from all fwmark 0x88de lookup 220\n";
static const char mullvad6[]=
    "218: from all lookup 254 suppress_prefixlength 0\n"
    "219: not from all fwmark 0x6d6f6c65 lookup 1836018789\n"
    "220: from all fwmark 0x88de lookup 220\n";
static const char early_mullvad[]=
    "95:\tfrom all lookup 254 suppress_prefixlength 0\n"
    "96:\tnot from all fwmark 0x6d6f6c65 lookup 1836018789\n";
static void mullvad_early_rules(void) {
    GError *e=NULL; g_autofree char *dir=g_dir_make_tmp("nmctl-mullvad-early-XXXXXX",&e); g_assert_no_error(e);
    g_autofree char *journal=g_build_filename(dir,"owned",NULL);
    Fake f={.calls=g_ptr_array_new_with_free_func(g_free),.collision=early_mullvad,.collision6=early_mullvad,.mullvad=TRUE,
        .foreign_routes="default dev wg0-mullvad table 1836018789 proto 4\n"};
    Policy p={.runner=fake_run,.runner_data=&f,.journal=journal,.vpn_up=TRUE};
    Uplink *u=fixture(); GHashTable *h=clients();
    g_assert_true(policy_apply(&p,u,h,&e)); g_assert_no_error(e);
    g_hash_table_replace(h,g_strdup("wlp3s0/68:3e:26:9d:c5:b5"),POLICY_MODE_VPN);
    g_assert_true(policy_apply(&p,u,h,&e)); g_assert_no_error(e);
    g_assert_nonnull(strstr(p.applied,"@vpn oifname \"wg0-mullvad\" return"));
    g_assert_nonnull(strstr(p.applied,"@managed counter reject"));
    g_assert_true(policy_cleanup(&p,&e)); g_assert_no_error(e);
    /* Reconnects may choose other numbers; an empty provider table is safe offline. */
    f.collision="91: from all lookup 254 suppress_prefixlength 0\n92: not from all fwmark 0x6d6f6c65 lookup 1836018789\n";
    f.foreign_routes=""; p.vpn_up=FALSE;
    g_assert_true(policy_apply(&p,u,h,&e)); g_assert_no_error(e);
    g_assert_null(strstr(p.applied,"@vpn oifname \"wg0-mullvad\" return"));
    g_assert_true(policy_cleanup(&p,&e)); g_assert_no_error(e);
    for (guint i=0;i<f.calls->len;i++) {
        const char *call=f.calls->pdata[i];
        g_assert_null(strstr(call,"rule del priority 95 ")); g_assert_null(strstr(call,"rule del priority 96 "));
        g_assert_null(strstr(call,"rule del priority 91 ")); g_assert_null(strstr(call,"rule del priority 92 "));
        g_assert_null(strstr(call,"delete table inet mullvad"));
    }
    fake_clear(&f); uplink_free(u); g_hash_table_unref(h); g_rmdir(dir);
}
static void mullvad_rule_impostors(void) {
    const char *bad[]={
        "95: from all lookup 254 suppress_prefixlength 0\n", /* incomplete */
        "96: not from all fwmark 0x6d6f6c65 lookup 1836018789\n",
        "95: from all lookup 254 suppress_prefixlength 0\n96: from all fwmark 0x6d6f6c65 lookup 1836018789\n", /* no inversion */
        "95: from all lookup 254 suppress_prefixlength 0\n96: not from all fwmark 0x6d6f6c65/0xffff0000 lookup 1836018789\n",
        "95: from all lookup 254 suppress_prefixlength 0\n96: not from all fwmark 0x6d6f6c65 lookup 999\n",
        "95: from all lookup 254 suppress_prefixlength 1\n96: not from all fwmark 0x6d6f6c65 lookup 1836018789\n",
        "95: from all lookup 254 suppress_prefixlength 0\n96: not from all fwmark 0x6d6f6c65 lookup 1836018789 iif eth0\n",
        "95: from all lookup 254 suppress_prefixlength 0\n95: from all lookup 254 suppress_prefixlength 0\n96: not from all fwmark 0x6d6f6c65 lookup 1836018789\n",
        "94: from all lookup 254 suppress_prefixlength 0\n96: not from all fwmark 0x6d6f6c65 lookup 1836018789\n",
        "96: from all lookup 254 suppress_prefixlength 0\n97: not from all fwmark 0x6d6f6c65 lookup 1836018789\n",
        "50: from all lookup 999\n95: from all lookup 254 suppress_prefixlength 0\n96: not from all fwmark 0x6d6f6c65 lookup 1836018789\n",
        NULL
    };
    GError *e=NULL; g_autofree char *dir=g_dir_make_tmp("nmctl-mullvad-reject-XXXXXX",&e); g_assert_no_error(e);
    g_autofree char *journal=g_build_filename(dir,"owned",NULL);
    Uplink *u=fixture(); GHashTable *h=clients();
    for (guint i=0;i<G_N_ELEMENTS(bad)+4;i++) {
        Fake f={.calls=g_ptr_array_new_with_free_func(g_free),.mullvad=TRUE,.collision=i<G_N_ELEMENTS(bad)-1 ? bad[i]:early_mullvad,
            .foreign_routes="default dev wg0-mullvad table 1836018789 proto 4\n"};
        if (i==G_N_ELEMENTS(bad)-1) f.mullvad=FALSE;
        if (i==G_N_ELEMENTS(bad)) f.foreign_routes="default dev enp2s0 table 1836018789\n";
        if (i==G_N_ELEMENTS(bad)+1) f.foreign_routes="default dev wg0-mullvad table 1836018789 nexthop dev enp2s0\n";
        if (i==G_N_ELEMENTS(bad)+2) f.foreign_routes="1.1.1.0/24 dev enp2s0 table 1836018789\n";
        if (i==G_N_ELEMENTS(bad)+3) { f.collision=early_mullvad; f.collision6=bad[0]; }
        Policy p={.runner=fake_run,.runner_data=&f,.journal=journal,.vpn_up=TRUE};
        g_assert_false(policy_apply(&p,u,h,&e)); g_assert_error(e,G_IO_ERROR,G_IO_ERROR_EXISTS); g_clear_error(&e);
        g_assert_false(p.owned); g_assert_false(f.table); g_assert_false(g_file_test(journal,G_FILE_TEST_EXISTS));
        for (guint j=0;j<f.calls->len;j++) g_assert_null(strstr(f.calls->pdata[j],"-batch"));
        fake_clear(&f);
    }
    uplink_free(u); g_hash_table_unref(h); g_rmdir(dir);
}
static void mullvad_priority(void) {
    GError *e=NULL; g_autofree char *dir=g_dir_make_tmp("nmctl-mullvad-XXXXXX",&e); g_assert_no_error(e);
    g_autofree char *journal=g_build_filename(dir,"owned",NULL);
    Fake f={.calls=g_ptr_array_new_with_free_func(g_free),.collision=mullvad4,.collision6=mullvad6};
    Policy p={.runner=fake_run,.runner_data=&f,.journal=journal,.vpn_up=TRUE};
    Uplink *u=fixture(); GHashTable *h=clients();
    g_assert_cmpuint(g_ascii_strtoull(POLICY_PRIORITY,NULL,10),<,98);
    g_assert_true(policy_apply(&p,u,h,&e)); g_assert_no_error(e);
    g_assert_true(g_hash_table_contains(f.rules,"priority " POLICY_PRIORITY " iif wlp3s0 fwmark " POLICY_MARK " lookup 42420"));
    g_assert_true(g_hash_table_contains(f.rules,"priority " POLICY_PRIORITY " iif wlp3s0 fwmark " POLICY_VPN_MARK " lookup 42421"));
    g_hash_table_replace(h,g_strdup("wlp3s0/68:3e:26:9d:c5:b5"),POLICY_MODE_VPN);
    g_assert_true(policy_apply(&p,u,h,&e)); g_assert_no_error(e);
    p.vpn_up=FALSE;
    g_assert_true(policy_apply(&p,u,h,&e)); g_assert_no_error(e);
    g_assert_nonnull(strstr(p.applied,"unreachable default metric 42760 table 42421"));
    g_assert_null(strstr(p.applied,"route add default dev wg0-mullvad"));
    g_assert_true(policy_cleanup(&p,&e)); g_assert_no_error(e);
    g_assert_cmpuint(g_hash_table_size(f.rules),==,0);
    for (guint i=0;i<f.calls->len;i++) {
        const char *call=f.calls->pdata[i];
        g_assert_null(strstr(call,"rule del priority 98 "));
        g_assert_null(strstr(call,"rule del priority 99 "));
        g_assert_null(strstr(call,"rule del priority 218 "));
        g_assert_null(strstr(call,"rule del priority 219 "));
        g_assert_null(strstr(call,"rule del priority 220 "));
    }
    /* An occupied 97 remains a real conflict; do not just disable preflight. */
    f.collision="97: from all lookup 888\n";
    guint before=f.calls->len;
    g_assert_false(policy_apply(&p,u,h,&e)); g_assert_error(e,G_IO_ERROR,G_IO_ERROR_EXISTS);
    g_assert_nonnull(strstr(e->message,"97: from all lookup 888")); g_clear_error(&e);
    g_assert_false(p.owned); g_assert_false(f.table);
    for (guint i=before;i<f.calls->len;i++) g_assert_null(strstr(f.calls->pdata[i],"-batch"));
    fake_clear(&f); uplink_free(u); g_hash_table_unref(h); g_rmdir(dir);
}
static void legacy_priority_recovery(void) {
    GError *e=NULL; g_autofree char *dir=g_dir_make_tmp("nmctl-legacy-XXXXXX",&e); g_assert_no_error(e);
    g_autofree char *journal=g_build_filename(dir,"owned",NULL);
    g_assert_true(g_file_set_contents(journal,"nmctl policy v2\nwlp3s0\n",-1,&e)); g_assert_no_error(e);
    Fake f={.calls=g_ptr_array_new_with_free_func(g_free),.table=TRUE,.route4=TRUE,.route6=TRUE,
        .rules=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,NULL),.collision=mullvad4,.collision6=mullvad6};
    g_hash_table_add(f.rules,g_strdup("priority 100 iif wlp3s0 fwmark " POLICY_MARK " lookup 42420"));
    g_hash_table_add(f.rules,g_strdup("priority 100 iif wlp3s0 fwmark " POLICY_VPN_MARK " lookup 42421"));
    /* Similar selectors in another table are not owned by nmctl. */
    const char *foreign="priority 100 iif wlp3s0 fwmark " POLICY_MARK " lookup 999";
    g_hash_table_add(f.rules,g_strdup(foreign));
    Policy p={.runner=fake_run,.runner_data=&f,.journal=journal};
    g_assert_true(policy_recover(&p,&e)); g_assert_no_error(e);
    g_assert_false(p.owned); g_assert_false(f.table); g_assert_false(f.route4); g_assert_false(f.route6);
    g_assert_cmpuint(g_hash_table_size(f.rules),==,1); g_assert_true(g_hash_table_contains(f.rules,foreign));
    g_assert_false(g_file_test(journal,G_FILE_TEST_EXISTS));
    fake_clear(&f); g_rmdir(dir);
}

static void cleanup_retry(void) {
    GError *e=NULL; g_autofree char *dir=g_dir_make_tmp("nmctl-retry-XXXXXX",&e); g_assert_no_error(e);
    g_autofree char *journal=g_build_filename(dir,"owned",NULL);
    Fake f={.calls=g_ptr_array_new_with_free_func(g_free)};
    Policy p={.runner=fake_run,.runner_data=&f,.journal=journal};
    Uplink *u=fixture(); GHashTable *h=clients();
    g_assert_true(policy_apply(&p,u,h,&e));
    f.fail_at=f.calls->len+4; /* Delete nft succeeds, rule deletion fails. */
    g_assert_false(policy_cleanup(&p,&e)); g_clear_error(&e);
    g_assert_true(p.owned); g_assert_true(p.cleanup_pending); g_assert_true(g_file_test(journal,G_FILE_TEST_EXISTS));
    g_assert_false(policy_apply(&p,u,h,&e)); g_assert_error(e,G_IO_ERROR,G_IO_ERROR_BUSY); g_clear_error(&e);
    f.fail_at=0; g_assert_true(policy_cleanup(&p,&e)); g_assert_no_error(e);
    g_assert_false(p.owned); g_assert_false(f.table); g_assert_cmpuint(g_hash_table_size(f.rules),==,0);
    fake_clear(&f); g_hash_table_unref(h); uplink_free(u); g_rmdir(dir);
}
static void runner(void) {
    GError *e=NULL; char *out=NULL;
    const char *literal[]={"/usr/bin/printf","%s","literal $(id); `id`",NULL};
    g_assert_true(policy_run(literal,NULL,&out,&e,NULL)); g_assert_no_error(e);
    g_assert_cmpstr(out,==,"literal $(id); `id`"); g_free(out);
    const char *fail[]={"/usr/bin/false",NULL};
    g_assert_false(policy_run(fail,NULL,NULL,&e,NULL)); g_assert_error(e,G_IO_ERROR,G_IO_ERROR_FAILED);
    g_assert_nonnull(strstr(e->message,"exit=1")); g_clear_error(&e);
}
static void rollback(void) {
    /* Every initial installation step fails independently and is recovered. */
    for (int fail=1;fail<=13;fail++) {
        GError *e=NULL; g_autofree char *dir=g_dir_make_tmp("nmctl-failure-XXXXXX",&e); g_assert_no_error(e);
        g_autofree char *journal=g_build_filename(dir,"owned",NULL);
        Fake f={.calls=g_ptr_array_new_with_free_func(g_free),.fail_at=fail};
        Policy p={.runner=fake_run,.runner_data=&f,.journal=journal}; Uplink *u=fixture(); GHashTable *h=clients();
        g_assert_false(policy_apply(&p,u,h,&e)); g_assert_nonnull(e); g_clear_error(&e);
        g_assert_false(p.owned); g_assert_false(f.table);
        g_assert_cmpuint(g_hash_table_size(f.rules),==,0); g_assert_false(f.route4); g_assert_false(f.route6);
        g_assert_false(g_file_test(journal,G_FILE_TEST_EXISTS));
        fake_clear(&f); g_hash_table_unref(h); uplink_free(u); g_rmdir(dir);
    }
}
static void update_failure(void) {
    for (int fail=2;fail<=8;fail++) {
        GError *e=NULL; g_autofree char *dir=g_dir_make_tmp("nmctl-update-XXXXXX",&e); g_assert_no_error(e);
        g_autofree char *journal=g_build_filename(dir,"owned",NULL);
        Fake f={.calls=g_ptr_array_new_with_free_func(g_free)};
        Policy p={.runner=fake_run,.runner_data=&f,.journal=journal,.vpn_up=TRUE}; Uplink *u=fixture(); GHashTable *h=clients();
        g_assert_true(policy_apply(&p,u,h,&e));
        g_hash_table_replace(h,g_strdup("wlp3s0/68:3e:26:9d:c5:b5"),POLICY_MODE_VPN);
        /* Force conntrack as the extra step before the final nft transaction. */
        p.reset_sources=g_ptr_array_new_with_free_func(g_free); g_ptr_array_add(p.reset_sources,g_strdup("10.42.0.20"));
        f.fail_at=f.calls->len+fail;
        g_assert_false(policy_apply(&p,u,h,&e)); g_assert_nonnull(e); g_clear_error(&e);
        g_assert_true(p.owned); g_assert_true(f.table); g_assert_null(p.applied);
        g_assert_true(g_file_test(journal,G_FILE_TEST_EXISTS));
        f.fail_at=0; g_assert_true(policy_apply(&p,u,h,&e)); g_assert_no_error(e);
        g_assert_true(policy_cleanup(&p,&e)); g_assert_no_error(e);
        g_ptr_array_unref(p.reset_sources); fake_clear(&f); g_hash_table_unref(h); uplink_free(u); g_rmdir(dir);
    }
}
static void capture_policy_log(const gchar *domain,GLogLevelFlags level,const gchar *message,gpointer data) {
    (void)domain; (void)level; g_string_append_printf(data,"%s\n",message);
}
static void request_diagnostics(void) {
    GError *e=NULL; g_autofree char *dir=g_dir_make_tmp("nmctl-logs-XXXXXX",&e); g_assert_no_error(e);
    g_autofree char *journal=g_build_filename(dir,"owned",NULL);
    Fake f={.calls=g_ptr_array_new_with_free_func(g_free),.fail_at=7};
    Policy p={.runner=fake_run,.runner_data=&f,.journal=journal,.request_id=42};
    Uplink *u=fixture(); GHashTable *h=clients();
    g_autoptr(GString) logs=g_string_new(NULL);
    guint handler=g_log_set_handler("nmctl-policy",G_LOG_LEVEL_MESSAGE,capture_policy_log,logs);
    gboolean ok=policy_apply(&p,u,h,&e);
    g_log_remove_handler("nmctl-policy",handler);
    g_assert_false(ok); g_assert_error(e,G_IO_ERROR,G_IO_ERROR_FAILED); g_clear_error(&e);
    g_assert_nonnull(strstr(logs->str,"request=42 command="));
    g_assert_nonnull(strstr(logs->str,"request=42 stdin="));
    g_assert_nonnull(strstr(logs->str,"request=42 command_result=failed"));
    g_assert_nonnull(strstr(logs->str,"error=injected failure"));
    g_assert_nonnull(strstr(logs->str,"phase=apply-failed initial=1 cleanup=rollback"));
    g_assert_false(p.owned); g_assert_false(g_file_test(journal,G_FILE_TEST_EXISTS));
    fake_clear(&f); g_hash_table_unref(h); uplink_free(u); g_rmdir(dir);
}
static void vpn_probe(void) {
    GError *e=NULL; Fake f={.calls=g_ptr_array_new_with_free_func(g_free),.links="[{\"ifname\":\"wg0-mullvad\",\"flags\":[\"UP\"]}]"};
    Policy p={.runner=fake_run,.runner_data=&f};
    f.vpn_routes="[{\"dst\":\"default\",\"dev\":\"wg0-mullvad\",\"table\":42421}]";
    g_assert_true(policy_probe_vpn(&p,&e)); g_assert_false(p.vpn_up);
    f.vpn_routes="[{\"dst\":\"default\",\"dev\":\"wg0-mullvad\",\"table\":51820}]";
    g_assert_true(policy_probe_vpn(&p,&e)); g_assert_true(p.vpn_up);
    f.links="[]"; g_assert_true(policy_probe_vpn(&p,&e)); g_assert_false(p.vpn_up);
    f.links="{}"; g_assert_false(policy_probe_vpn(&p,&e)); g_assert_error(e,G_IO_ERROR,G_IO_ERROR_INVALID_DATA); g_clear_error(&e);
    fake_clear(&f);
}

static void vpn_interfaces(void) {
    Fake f={.calls=g_ptr_array_new_with_free_func(g_free),.wireguard="offline wg1 wg0\n",
        .links="[{\"ifname\":\"eth0\",\"flags\":[\"UP\"]},{\"ifname\":\"wg0\",\"flags\":[\"UP\"]},"
               "{\"ifname\":\"wg1\",\"flags\":[\"UP\"]},{\"ifname\":\"offline\",\"flags\":[]}]",
        .vpn_routes="[{\"dev\":\"eth0\",\"dst\":\"default\"},{\"dev\":\"wg0\",\"dst\":\"default\"},"
                    "{\"dev\":\"wg1\",\"dst\":\"default\",\"table\":42421},{\"dev\":\"offline\",\"dst\":\"default\"}]"};
    Policy p={.runner=fake_run,.runner_data=&f,.vpn_iface="eth0",.require_wireguard=TRUE};
    g_autoptr(GVariant) choices=NULL;
    g_autoptr(GError) error=NULL;
    g_assert_true(policy_probe_interfaces(&p,&choices,&error));
    g_assert_no_error(error);
    g_assert_false(p.vpn_up);
    g_assert_cmpuint(g_variant_n_children(choices),==,1);
    const char *name;
    g_variant_get_child(choices,0,"&s",&name);
    g_assert_cmpstr(name,==,"wg0");
    p.vpn_iface="wg0";
    g_assert_true(policy_probe_vpn(&p,&error)); g_assert_true(p.vpn_up);
    f.wireguard="";
    g_assert_true(policy_probe_vpn(&p,&error)); g_assert_false(p.vpn_up);
    fake_clear(&f);
}

static void shared_interfaces(void) {
    g_assert_true(network_is_shared_kind(NM_DEVICE_TYPE_ETHERNET,TRUE,FALSE,NM_802_11_MODE_UNKNOWN,"shared"));
    g_assert_true(network_is_shared_kind(NM_DEVICE_TYPE_WIFI,TRUE,FALSE,NM_802_11_MODE_AP,"shared"));
    g_assert_false(network_is_shared_kind(NM_DEVICE_TYPE_ETHERNET,TRUE,FALSE,NM_802_11_MODE_UNKNOWN,"auto"));
    g_assert_false(network_is_shared_kind(NM_DEVICE_TYPE_ETHERNET,FALSE,FALSE,NM_802_11_MODE_UNKNOWN,"shared"));
    g_assert_false(network_is_shared_kind(NM_DEVICE_TYPE_ETHERNET,TRUE,TRUE,NM_802_11_MODE_UNKNOWN,"shared"));
    g_assert_false(network_is_shared_kind(NM_DEVICE_TYPE_WIFI,TRUE,FALSE,NM_802_11_MODE_INFRA,"shared"));
    g_assert_false(network_is_shared_kind(NM_DEVICE_TYPE_BRIDGE,TRUE,TRUE,NM_802_11_MODE_UNKNOWN,"shared"));
    Uplink *u=fixture(); GHashTable *h=clients(); GError *e=NULL;
    g_hash_table_add(h,g_strdup("enx00e04c0b4440/02:11:22:33:44:55"));
    g_ptr_array_add(u->routes4,g_strdup("10.43.0.0/24 dev enx00e04c0b4440"));
    g_autofree char *nft=policy_nft_script(u,h,FALSE,&e),*routes=policy_route_script(u,4);
    g_assert_no_error(e); g_assert_nonnull(strstr(nft,"\"enx00e04c0b4440\" . 02:11:22:33:44:55"));
    g_assert_nonnull(strstr(routes,"10.43.0.0/24 dev enx00e04c0b4440"));
    g_hash_table_unref(h); uplink_free(u);
}
static void wired_discovery(void) {
    GPtrArray *a=g_ptr_array_new_with_free_func((GDestroyNotify)client_free);
    const char *iface="enx00e04c0b4440",*mac="02:11:22:33:44:55";
    wired_merge_neighbor(a,iface,mac,"10.43.0.20",NUD_STALE);
    wired_merge_neighbor(a,iface,mac,"2001:db8::20",NUD_REACHABLE);
    wired_merge_neighbor(a,iface,mac,"10.43.0.20",NUD_STALE);
    wired_merge_neighbor(a,iface,"ff:ff:ff:ff:ff:ff","10.43.0.99",NUD_REACHABLE);
    wired_merge_neighbor(a,iface,"02:11:22:33:44:77","10.43.0.99",NUD_INCOMPLETE);
    g_assert_cmpuint(a->len,==,1);
    Client *c=a->pdata[0]; g_assert_true(c->neighbor_valid); g_assert_cmpint(c->state,==,CLIENT_REACHABLE);
    g_assert_cmpstr(c->addresses,==,"10.43.0.20, 2001:db8::20");
    clients_merge_leases(a,iface,
        "2000 02:11:22:33:44:55 10.43.0.20 wired-pc *\n"
        "2000 02:11:22:33:44:66 10.43.0.21 sleeping-pc *\n"
        "0 02:11:22:33:44:77 10.43.0.22 infinite *\n"
        "900 02:11:22:33:44:88 10.43.0.23 expired *\n"
        "invalid 02:11:22:33:44:99 10.43.0.24 invalid *\n"
        "2000 02:11:22:33:44:aa 10.43.0.20 wrong-owner *\n",1000,TRUE);
    g_assert_cmpuint(a->len,==,3); g_assert_cmpstr(c->name,==,"wired-pc"); g_assert_cmpint(c->name_source,==,NAME_DHCP);
    Client *sleeping=client_find(a,"02:11:22:33:44:66");
    g_assert_true(sleeping->lease_valid); g_assert_false(sleeping->neighbor_valid);
    g_assert_cmpint(sleeping->state,==,CLIENT_UNCONFIRMED);
    g_assert_null(sleeping->neighbor_addresses);
    wired_merge_neighbor(a,iface,sleeping->mac,"10.43.0.21",NUD_FAILED);
    g_assert_cmpint(sleeping->state,==,CLIENT_FAILED);
    wired_merge_neighbor(a,iface,sleeping->mac,"2001:db8::21",NUD_REACHABLE);
    g_assert_cmpint(sleeping->state,==,CLIENT_REACHABLE);
    clients_merge_leases(a,"other0","2000 02:11:22:33:44:55 10.43.0.20 wrong-interface *",1000,FALSE);
    g_assert_cmpstr(c->name,==,"wired-pc"); g_assert_cmpint(c->name_source,==,NAME_DHCP);
    g_autoptr(GVariant) variant=g_variant_ref_sink(client_to_variant(c));
    Client *copy=client_from_variant(variant);
    g_assert_cmpstr(copy->mac,==,c->mac); g_assert_cmpstr(copy->addresses,==,c->addresses);
    g_assert_cmpstr(copy->neighbor_addresses,==,c->neighbor_addresses); g_assert_cmpint(copy->state,==,CLIENT_REACHABLE);
    client_free(copy); g_ptr_array_unref(a);
}
static GPtrArray *wired_fixture(void) {
    GPtrArray *a=g_ptr_array_new_with_free_func((GDestroyNotify)client_free);
    wired_merge_neighbor(a,"enx00e04c0b4440","02:11:22:33:44:55","10.43.0.20",NUD_REACHABLE);
    wired_merge_neighbor(a,"enx00e04c0b4440","02:11:22:33:44:55","2001:db8::20",NUD_STALE);
    return a;
}
static void accounting_data(void) {
    GPtrArray *a=wired_fixture(); Client *c=a->pdata[0]; GError *e=NULL;
    g_autofree char *rules=accounting_rules(a,&e);
    g_assert_no_error(e); g_assert_nonnull(strstr(rules,"ether saddr 02:11:22:33:44:55"));
    g_assert_nonnull(strstr(rules,"ip daddr 10.43.0.20")); g_assert_nonnull(strstr(rules,"ip6 daddr 2001:db8::20"));
    g_assert_null(strstr(rules,"accept")); g_assert_null(strstr(rules,"mark"));
    g_autofree char *up=accounting_counter_name(c,TRUE),*down=accounting_counter_name(c,FALSE);
    g_autofree char *json=g_strdup_printf("{\"nftables\":[{\"counter\":{\"family\":\"inet\",\"table\":\"nmctl_accounting\",\"name\":\"%s\",\"bytes\":5000000000}},{\"counter\":{\"family\":\"inet\",\"table\":\"nmctl_accounting\",\"name\":\"%s\",\"bytes\":9000000000}}]}",up,down);
    g_assert_true(accounting_parse(json,a,&e)); g_assert_no_error(e);
    g_assert_true(c->has_rx); g_assert_true(c->has_tx); g_assert_cmpuint(c->rx,==,5000000000ULL); g_assert_cmpuint(c->tx,==,9000000000ULL);
    g_assert_cmpint(c->sampled_at,>,0);
    g_assert_true(accounting_parse("{\"nftables\":[{\"counter\":{\"name\":null,\"bytes\":\"bad\"}}]}",a,&e));
    g_assert_false(c->has_rx); g_assert_false(c->has_tx);
    g_assert_false(accounting_parse("[]",a,&e)); g_assert_error(e,G_IO_ERROR,G_IO_ERROR_INVALID_DATA); g_clear_error(&e);
    g_free(c->neighbor_addresses); c->neighbor_addresses=g_strdup("10.0.0.2; flush ruleset");
    g_assert_null(accounting_rules(a,&e)); g_assert_error(e,G_IO_ERROR,G_IO_ERROR_INVALID_ARGUMENT); g_clear_error(&e);
    g_ptr_array_unref(a);
}
typedef struct { GPtrArray *calls; gboolean exists; guint fail; } AccountingFake;
static gboolean accounting_runner(const char *const *argv,const char *input,char **out,GError **error,gpointer data) {
    AccountingFake *f=data; g_autofree char *command=g_strjoinv(" ",(char**)argv);
    g_ptr_array_add(f->calls,g_strdup(input ?: command));
    if (f->calls->len==f->fail) { g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_FAILED,"injected"); return FALSE; }
    if (out) *out=g_strdup(strstr(command,"-j") ? "{\"nftables\":[{\"table\":{\"family\":\"inet\",\"name\":\"nmctl_accounting\",\"comment\":\"nmctl accounting v1\"}}]}" : (f->exists ? "table inet nmctl_accounting\n":""));
    if (input) f->exists=TRUE;
    if (strstr(command,"delete table")) f->exists=FALSE;
    return TRUE;
}
static void accounting_transactions(void) {
    GError *e=NULL; g_autofree char *dir=g_dir_make_tmp("nmctl-accounting-XXXXXX",&e); g_assert_no_error(e);
    g_autofree char *journal=g_build_filename(dir,"owned",NULL);
    AccountingFake f={.calls=g_ptr_array_new_with_free_func(g_free)};
    Accounting a={.runner=accounting_runner,.runner_data=&f,.journal=journal}; GPtrArray *clients=wired_fixture();
    g_assert_true(accounting_update(&a,clients,&e)); g_assert_no_error(e); g_assert_true(a.owned);
    guint before=f.calls->len;
    g_assert_true(accounting_update(&a,clients,&e)); g_assert_cmpuint(f.calls->len,==,before+1); /* read only */
    Client *c=clients->pdata[0]; client_add_address(c,"10.43.0.30",TRUE); before=f.calls->len;
    g_assert_true(accounting_update(&a,clients,&e)); g_assert_cmpuint(f.calls->len,==,before+2);
    const char *script=f.calls->pdata[before];
    g_assert_nonnull(strstr(script,"flush chain")); g_assert_null(strstr(script,"add counter")); g_assert_null(strstr(script,"delete counter"));
    /* Failed atomic update must not commit the new address mapping in memory. */
    client_add_address(c,"10.43.0.31",TRUE); f.fail=f.calls->len+1;
    g_assert_false(accounting_update(&a,clients,&e)); g_clear_error(&e);
    g_assert_null(strstr(a.rules,"10.43.0.31")); f.fail=0;
    g_assert_true(accounting_update(&a,clients,&e));
    f.fail=f.calls->len+3; /* delete-table fails, journal survives */
    g_assert_false(accounting_cleanup(&a,&e)); g_clear_error(&e); g_assert_true(g_file_test(journal,G_FILE_TEST_EXISTS));
    f.fail=0; g_assert_true(accounting_recover(&a,&e)); g_assert_false(a.owned); g_assert_false(f.exists);
    f.exists=TRUE; before=f.calls->len;
    g_assert_false(accounting_update(&a,clients,&e)); g_assert_error(e,G_IO_ERROR,G_IO_ERROR_EXISTS); g_clear_error(&e);
    g_assert_cmpuint(f.calls->len,==,before+1); g_assert_false(a.owned); g_assert_false(g_file_test(journal,G_FILE_TEST_EXISTS));
    f.exists=FALSE; f.fail=f.calls->len+2; /* first creation fails: rollback journal */
    g_assert_false(accounting_update(&a,clients,&e)); g_clear_error(&e); g_assert_false(a.owned);
    g_assert_false(g_file_test(journal,G_FILE_TEST_EXISTS));
    accounting_clear(&a); g_ptr_array_unref(clients); g_ptr_array_unref(f.calls); g_rmdir(dir);
}
static void mdns_names(void) {
    g_autoptr(GVariant) good=g_variant_ref_sink(g_variant_new("(iiissu)",7,0,0,"10.42.1.216","desktop.local",4u));
    g_autofree char *name=mdns_name_from_reply(good,7,"10.42.1.216");
    g_assert_cmpstr(name,==,"desktop.local");
    g_assert_null(mdns_name_from_reply(good,8,"10.42.1.216"));
    g_assert_null(mdns_name_from_reply(good,7,"10.42.1.217"));
    g_assert_null(mdns_name_from_reply(NULL,7,"10.42.1.216"));
    g_autoptr(GVariant) v6=g_variant_ref_sink(g_variant_new("(iiissu)",7,1,1,"fe80::1","phone.local",4u));
    g_autofree char *ipv6=mdns_name_from_reply(v6,7,"fe80:0:0:0:0:0:0:1");
    g_assert_cmpstr(ipv6,==,"phone.local");
    g_autoptr(GVariant) bad=g_variant_ref_sink(g_variant_new("(iiissu)",7,0,0,"10.42.1.216","bad\nname",4u));
    g_assert_null(mdns_name_from_reply(bad,7,"10.42.1.216"));
    g_autoptr(GVariant) wrong=g_variant_ref_sink(g_variant_new("(s)","wrong signature"));
    g_assert_null(mdns_name_from_reply(wrong,7,"10.42.1.216"));
    GPtrArray *clients=wired_fixture(); Client *c=clients->pdata[0]; c->name=g_strdup("dhcp-name");
    clients_add_mdns(clients); g_assert_cmpstr(c->name,==,"dhcp-name");
    g_autofree char *display=device_display_name(c->name),*unknown=device_display_name(NULL);
    g_assert_cmpstr(display,==,"dhcp-name"); g_assert_cmpstr(unknown,==,"未命名设备");
    g_ptr_array_unref(clients);
}


typedef struct {
    const char *tables,*own,*route,*mark,*failure;
    guint lookups;
    gboolean denied;
} RouteFake;
static gboolean route_runner(const char *const *argv,const char *input,char **out,GError **error,gpointer data) {
    RouteFake *f=data; g_assert_null(input);
    g_autofree char *command=g_strjoinv(" ",(char**)argv);
    if (out) *out=NULL;
    if (f->denied) { g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_PERMISSION_DENIED,"Netlink denied"); return FALSE; }
    if (strstr(command,"list tables")) { *out=g_strdup(f->tables ?: "{\"nftables\":[]}"); return TRUE; }
    if (strstr(command,"list table inet nmctl_bypass")) { *out=g_strdup(f->own ?: "{\"nftables\":[]}"); return TRUE; }
    g_assert_nonnull(strstr(command,"-j -4 route get 1.1.1.1 from 10.43.0.20 iif enx00e04c0b4440 mark "));
    if (f->mark) { g_autofree char *mark=g_strdup_printf("mark %s",f->mark); g_assert_nonnull(strstr(command,mark)); }
    f->lookups++;
    if (f->failure) { g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_FAILED,f->failure); return FALSE; }
    *out=g_strdup(f->route ?: "[{\"dev\":\"enp5s0\"}]"); return TRUE;
}
static GVariant *route_check(RouteFake *f,GPtrArray *clients,const char *expected,gboolean external) {
    g_autoptr(GVariant) result=route_states_read(route_runner,f,clients,"enp5s0","wg0-mullvad");
    g_assert_cmpuint(g_variant_n_children(result),==,1);
    GVariant *entry=g_variant_get_child_value(result,0);
    const char *mode=NULL,*key=NULL; gboolean ext=FALSE;
    g_assert_true(g_variant_lookup(entry,"Mode","&s",&mode)); g_assert_cmpstr(mode,==,expected);
    g_assert_true(g_variant_lookup(entry,"Key","&s",&key)); g_assert_cmpstr(key,==,"enx00e04c0b4440/02:11:22:33:44:55");
    g_assert_true(g_variant_lookup(entry,"External","b",&ext)); g_assert_cmpint(ext,==,external);
    return entry;
}
static void route_status(void) {
    GPtrArray *clients=wired_fixture();
    RouteFake f={.mark="0"};
    g_variant_unref(route_check(&f,clients,"direct",FALSE));
    g_autoptr(GHashTable) managed=g_hash_table_new(g_str_hash,g_str_equal);
    g_hash_table_add(managed,"enx00e04c0b4440/02:11:22:33:44:55");
    guint original_lookups=f.lookups;
    g_autoptr(GVariant) filtered=route_states_read_filtered(route_runner,&f,clients,"enp5s0","wg0-mullvad",managed);
    g_autoptr(GVariant) entry=g_variant_get_child_value(filtered,0);
    const char *filtered_mode=NULL;
    g_assert_true(g_variant_lookup(entry,"Mode","&s",&filtered_mode));
    g_assert_cmpstr(filtered_mode,==,"unknown");
    g_assert_cmpuint(f.lookups,==,original_lookups);
    /* An external USB rule chooses the route even when nmctl has no saved selection. */
    f.tables="{\"nftables\":[{\"table\":{\"family\":\"inet\",\"name\":\"usb_vpn\"}}]}";
    g_variant_unref(route_check(&f,clients,"direct",TRUE));
    f.route="[{\"dev\":\"wg0-mullvad\"}]";
    g_variant_unref(route_check(&f,clients,"vpn",TRUE));
    f.route="[{\"dev\":\"tun-other\"}]";
    g_variant_unref(route_check(&f,clients,"other",TRUE));
    f.failure="Network is unreachable"; g_variant_unref(route_check(&f,clients,"blocked",TRUE));
    f.failure="Cannot open netlink socket: Operation not permitted"; g_variant_unref(route_check(&f,clients,"unknown",TRUE));
    f.failure=NULL; f.route="{}"; g_variant_unref(route_check(&f,clients,"unknown",TRUE));
    f.denied=TRUE; g_variant_unref(route_check(&f,clients,"unknown",FALSE)); f.denied=FALSE;
    Client *c=clients->pdata[0]; g_clear_pointer(&c->neighbor_addresses,g_free);
    guint before=f.lookups; g_variant_unref(route_check(&f,clients,"unknown",TRUE)); g_assert_cmpuint(f.lookups,==,before);
    g_ptr_array_unref(clients);
}
static void route_live_sets(void) {
    GPtrArray *clients=wired_fixture();
    RouteFake f={.tables="{\"nftables\":[{\"table\":{\"family\":\"inet\",\"name\":\"nmctl_bypass\"}}]}",.mark=POLICY_MARK};
    f.own="{\"nftables\":[{\"set\":{\"family\":\"inet\",\"table\":\"nmctl_bypass\",\"name\":\"direct\",\"elem\":[{\"concat\":[\"enx00e04c0b4440\",\"02:11:22:33:44:55\"]}]}}]}";
    g_variant_unref(route_check(&f,clients,"direct",FALSE));
    f.own="{\"nftables\":[{\"set\":{\"family\":\"inet\",\"table\":\"nmctl_bypass\",\"name\":\"vpn\",\"elem\":[{\"elem\":{\"val\":{\"concat\":[\"enx00e04c0b4440\",\"02:11:22:33:44:55\"]}}}]}}]}";
    f.mark=POLICY_VPN_MARK; f.route="[{\"dev\":\"wg0-mullvad\"}]";
    g_variant_unref(route_check(&f,clients,"vpn",FALSE));
    f.own="{\"nftables\":[{\"set\":{\"family\":\"inet\",\"table\":\"nmctl_bypass\",\"name\":\"direct\",\"elem\":[{\"concat\":[\"enx00e04c0b4440\",\"02:11:22:33:44:55\"]}]}},{\"rule\":{\"table\":\"nmctl_bypass\",\"chain\":\"forward_clients\",\"expr\":[{\"drop\":null}]}}]}";
    guint before=f.lookups; g_variant_unref(route_check(&f,clients,"blocked",FALSE)); g_assert_cmpuint(f.lookups,==,before);
    f.tables="{\"nftables\":[{\"table\":{\"family\":\"inet\",\"name\":\"nmctl_bypass\"}},{\"table\":{\"family\":\"inet\",\"name\":\"usb_vpn\"}}]}";
    g_variant_unref(route_check(&f,clients,"unknown",TRUE));
    g_ptr_array_unref(clients);
}
static void route_actions(void) {
    g_assert_null(route_action_label("direct",TRUE));
    g_assert_cmpstr(route_action_label("direct",FALSE),==,"切回 VPN");
    g_assert_null(route_action_label("vpn",FALSE));
    g_assert_cmpstr(route_action_label("vpn",TRUE),==,"绕过 VPN");
    const char *uncertain[]={NULL,"unknown","blocked","other"};
    for (guint i=0;i<G_N_ELEMENTS(uncertain);i++) {
        g_assert_cmpstr(route_action_label(uncertain[i],TRUE),==,"设为直连");
        g_assert_cmpstr(route_action_label(uncertain[i],FALSE),==,"设为 VPN");
    }
}


static void vendor_prefixes(void) {
    VendorDb *db=vendor_db_new();
    g_assert_cmpuint(vendor_db_add_nmap(db,"# test\n001122 Generic NIC\nAABBCC Other\ninvalid row\n"),==,2);
    const char *csv="Registry,Assignment,Organization Name,Organization Address\r\n"
        "MA-L,001122,Base Vendor,Address\r\n"
        "MA-M,0011223,Medium Vendor,Address\r\n"
        "MA-S,001122334,\"Small \"\"Lab\"\", Ltd.\",\"Address, with commas\"\r\n"
        "IAB,0050c2abc,IAB Vendor,Address\r\n"
        "MA-L,too-long,Invalid,Address\n"
        "MA-M,001122,Invalid length,Address\n"
        "MA-L,001133,\"Unclosed quote,Address\n"
        "MA-L,001144,\"Bad\"tail,Address\n";
    g_assert_cmpuint(vendor_db_add_csv(db,csv),==,4);
    const char *prefix=NULL,*source=NULL;
    g_assert_cmpstr(vendor_db_lookup(db,"00:11:22:aa:bb:cc",&prefix,&source),==,"Base Vendor");
    g_assert_cmpstr(prefix,==,"001122"); g_assert_cmpstr(source,==,"IEEE MA-L");
    g_assert_cmpstr(vendor_db_lookup(db,"00:11:22:30:00:01",&prefix,&source),==,"Medium Vendor");
    g_assert_cmpstr(prefix,==,"0011223");
    g_assert_cmpstr(vendor_db_lookup(db,"00:11:22:33:44:55",&prefix,&source),==,"Small \"Lab\", Ltd.");
    g_assert_cmpstr(source,==,"IEEE MA-S");
    g_assert_cmpstr(vendor_db_lookup(db,"00:50:c2:ab:c0:01",&prefix,&source),==,"IAB Vendor");
    g_assert_cmpstr(source,==,"IEEE IAB");
    g_assert_cmpuint(vendor_db_add_nmap(db,"001122 Do not override IEEE\n"),==,0);
    g_assert_null(vendor_db_lookup(db,"00:99:88:11:22:33",NULL,NULL));
    g_assert_null(vendor_db_lookup(db,"00:00:00:00:00:00",NULL,NULL));
    g_assert_null(vendor_db_lookup(db,"01:11:22:33:44:55",NULL,NULL));
    g_assert_null(vendor_db_lookup(db,"02:11:22:33:44:55",NULL,NULL));
    g_assert_null(vendor_db_lookup(db,"invalid",NULL,NULL));
    vendor_db_free(db);
}
static Client *identity_client(const char *mac,const char *name,ClientNameSource source) {
    Client *c=g_new0(Client,1); c->iface=g_strdup("enx00e04c0b4440"); c->mac=g_strdup(mac);
    c->name=g_strdup(name); c->name_source=source; return c;
}
static void identity_mac(void) {
    VendorDb *db=vendor_db_new();
    vendor_db_add_csv(db,"MA-L,787B8A,\"Apple, Inc.\",Address\nMA-L,7A7B8A,\"Apple, Inc.\",Address\nMA-L,001122,Intel Corporation,Address\nMA-L,001133,Samsung Electronics,Address\n");
    Client *c=identity_client("78:7b:8a:c8:92:3d",NULL,NAME_NONE);
    client_identify(c,db);
    g_assert_cmpstr(c->vendor,==,"Apple, Inc."); g_assert_cmpint(c->device_kind,==,DEVICE_APPLE);
    g_assert_false(c->mac_local); g_assert_nonnull(strstr(c->identity_reason,"IEEE MA-L"));
    g_assert_nonnull(strstr(c->identity_reason,"787B8A/24"));
    /* Apple hardware may run Windows: keep vendor and OS hints independent. */
    c->name=g_strdup("DESKTOP-AB12CD3"); c->name_source=NAME_DHCP;
    client_identify(c,db); g_assert_cmpint(c->device_kind,==,DEVICE_WINDOWS);
    g_assert_cmpstr(c->vendor,==,"Apple, Inc."); g_assert_nonnull(strstr(c->identity_reason,"DHCP"));
    g_free(c->name); c->name=NULL; g_free(c->mac); c->mac=g_strdup("7a:7b:8a:c8:92:3d");
    client_identify(c,db); g_assert_true(c->mac_local); g_assert_null(c->vendor);
    g_assert_cmpint(c->device_kind,==,DEVICE_UNKNOWN);
    c->name=g_strdup("Alice-iPhone"); c->name_source=NAME_MDNS;
    client_identify(c,db); g_assert_cmpint(c->device_kind,==,DEVICE_APPLE);
    g_assert_null(c->vendor); g_assert_nonnull(strstr(c->identity_reason,"mDNS"));
    g_assert_nonnull(strstr(c->identity_reason,"本地管理"));
    g_clear_pointer(&c->name,g_free); g_free(c->mac); c->mac=g_strdup("00:11:22:33:44:55");
    client_identify(c,db); g_assert_cmpstr(c->vendor,==,"Intel Corporation");
    g_assert_cmpint(c->device_kind,==,DEVICE_UNKNOWN);
    g_free(c->mac); c->mac=g_strdup("00:11:33:33:44:55");
    client_identify(c,db); g_assert_cmpstr(c->vendor,==,"Samsung Electronics");
    g_assert_cmpint(c->device_kind,==,DEVICE_UNKNOWN);
    client_free(c); vendor_db_free(db);
}
static void identity_names(void) {
    const struct { const char *name; DeviceKind expected; } cases[]={
        {"Alice的iPhone",DEVICE_APPLE}, {"Alice-MacBook-Pro.local",DEVICE_APPLE},
        {"MacBookPro.local",DEVICE_APPLE}, {"iPad.local",DEVICE_APPLE},
        {"DESKTOP-AB12CD3",DEVICE_WINDOWS}, {"LAPTOP-12ABCD3.local",DEVICE_WINDOWS},
        {"alice-windows-pc",DEVICE_WINDOWS}, {"WIN11.local",DEVICE_WINDOWS},
        {"android-123456789",DEVICE_ANDROID}, {"Android.local",DEVICE_ANDROID},
        {"Pixel-8",DEVICE_ANDROID}, {"Pixel-4-XL",DEVICE_ANDROID},
        {"Alice-Pixel-9-Pro-XL.local",DEVICE_ANDROID}, {"Pixel-8a",DEVICE_ANDROID},
        {"Pixel Fold",DEVICE_ANDROID}, {"Pixel-Tablet",DEVICE_ANDROID},
        {"Pixelbook",DEVICE_UNKNOWN}, {"Pixel-Watch",DEVICE_UNKNOWN},
        {"Pixel",DEVICE_UNKNOWN}, {"Pixel-8bit",DEVICE_UNKNOWN},
        {"notpixel-8",DEVICE_UNKNOWN}, {"windows-Pixel-8",DEVICE_UNKNOWN},
        {"DESKTOP-home",DEVICE_UNKNOWN}, {"darwin",DEVICE_UNKNOWN},
        {"Galaxy-Book",DEVICE_UNKNOWN}, {"Samsung",DEVICE_UNKNOWN},
        {"my-iphone-android",DEVICE_UNKNOWN}, {"notiphone",DEVICE_UNKNOWN},
        {"invalid-\xff",DEVICE_UNKNOWN}, {NULL,DEVICE_UNKNOWN}
    };
    VendorDb *db=vendor_db_new();
    Client *c=identity_client("02:11:22:33:44:55",NULL,NAME_DHCP);
    for (guint i=0;i<G_N_ELEMENTS(cases);i++) {
        g_free(c->name); c->name=g_strdup(cases[i].name);
        client_identify(c,db);
        g_assert_cmpint(c->device_kind,==,cases[i].expected); g_assert_null(c->vendor);
        g_assert_true(c->mac_local); g_assert_nonnull(c->identity_reason);
        if (cases[i].expected!=DEVICE_UNKNOWN) {
            g_assert_nonnull(strstr(c->identity_reason,"DHCP 主机名"));
            g_assert_null(strstr(device_kind_label(c->device_kind),"疑似"));
        }
    }
    client_free(c); vendor_db_free(db);
}
static void shared_snapshot_names(void) {
    g_autoptr(GPtrArray) source=g_ptr_array_new_with_free_func((GDestroyNotify)share_free);
    g_autoptr(GPtrArray) target=g_ptr_array_new_with_free_func((GDestroyNotify)share_free);
    for (guint i=0;i<2;i++) {
        SharedNetwork *h=g_new0(SharedNetwork,1),*view=g_new0(SharedNetwork,1);
        h->iface=g_strdup(i ? "eth0":"wlan0"); h->wired=i;
        h->clients=g_ptr_array_new_with_free_func((GDestroyNotify)client_free);
        Client *c=identity_client("02:11:22:33:44:55",NULL,NAME_NONE);
        g_free(c->iface); c->iface=g_strdup(h->iface); c->wired=i;
        c->has_signal=!i; c->signal=-42; c->connected=123;
        c->rx_mbps=866.7; c->tx_mbps=400; c->has_rx=TRUE; c->has_tx=TRUE;
        c->rx=321; c->tx=654; c->sampled_at=1000000;
        g_ptr_array_add(h->clients,c); g_ptr_array_add(source,h);
        view->iface=g_strdup(h->iface); view->wired=i; g_ptr_array_add(target,view);
    }
    SharedNetwork *wifi=source->pdata[0],*view=target->pdata[0];
    clients_merge_leases(wifi->clients,"wlan0","200 02:11:22:33:44:55 10.42.0.2 Pixel-8 *\n200 02:00:00:00:00:02 10.42.0.3 old-offline-device *\n",100,FALSE);
    clients_add_identity(wifi->clients);
    g_autoptr(GVariant) legacy=g_variant_ref_sink(shares_to_variant(source,TRUE));
    shares_apply_snapshot(target,legacy,1000000,2000000);
    g_assert_null(view->clients); /* Older daemon cannot supply wireless names. */
    g_assert_nonnull(((SharedNetwork*)target->pdata[1])->clients);
    g_autoptr(GVariant) snapshot=g_variant_ref_sink(shares_to_variant(source,FALSE));
    shares_apply_snapshot(target,snapshot,1000000,12000000);
    g_assert_null(view->clients); /* Stale snapshots must allow a fresh scan. */
    shares_apply_snapshot(target,snapshot,1000000,2000000);
    g_assert_cmpuint(view->clients->len,==,1); /* Lease-only peers aren't associated. */
    Client *c=view->clients->pdata[0];
    g_assert_cmpstr(c->name,==,"Pixel-8"); g_assert_cmpint(c->name_source,==,NAME_DHCP);
    g_assert_cmpint(c->device_kind,==,DEVICE_ANDROID); g_assert_false(c->wired);
    g_assert_true(c->has_signal); g_assert_cmpint(c->signal,==,-42);
    g_assert_cmpuint(c->connected,==,123); g_assert_cmpfloat(c->rx_mbps,==,866.7);
    g_assert_cmpfloat(c->tx_mbps,==,400); g_assert_true(c->has_rx); g_assert_true(c->has_tx);
    g_assert_cmpuint(c->rx,==,321); g_assert_cmpuint(c->tx,==,654);
    g_assert_cmpint(c->sampled_at,==,1000000);
    clients_merge_leases(wifi->clients,"wlan0","300 02:11:22:33:44:55 10.42.0.2 Pixel-4-XL *\n",150,FALSE);
    clients_add_identity(wifi->clients);
    g_autoptr(GVariant) updated=g_variant_ref_sink(shares_to_variant(source,FALSE));
    shares_apply_snapshot(target,updated,2000000,3000000);
    g_assert_cmpstr(((Client*)view->clients->pdata[0])->name,==,"Pixel-4-XL");
}
static void identity_variant(void) {
    VendorDb *db=vendor_db_new(); vendor_db_add_csv(db,"MA-L,787B8A,\"Apple, Inc.\",Address\n");
    Client *c=identity_client("78:7b:8a:c8:92:3d","Alice-iPhone.local",NAME_MDNS);
    client_identify(c,db);
    g_autoptr(GVariant) value=g_variant_ref_sink(client_to_variant(c));
    Client *copy=client_from_variant(value); g_assert_nonnull(copy);
    g_assert_cmpstr(copy->vendor,==,c->vendor); g_assert_cmpstr(copy->identity_reason,==,c->identity_reason);
    g_assert_cmpint(copy->device_kind,==,DEVICE_APPLE); g_assert_cmpint(copy->name_source,==,NAME_MDNS);
    g_assert_false(copy->mac_local);
    client_free(copy); client_free(c); vendor_db_free(db);
    GVariantBuilder b; g_variant_builder_init(&b,G_VARIANT_TYPE_VARDICT);
    g_variant_builder_add(&b,"{sv}","Interface",g_variant_new_string("enx00e04c0b4440"));
    g_variant_builder_add(&b,"{sv}","MAC",g_variant_new_string("02:11:22:33:44:55"));
    g_variant_builder_add(&b,"{sv}","DeviceKind",g_variant_new_uint32(999));
    g_variant_builder_add(&b,"{sv}","NameSource",g_variant_new_uint32(999));
    g_autoptr(GVariant) invalid=g_variant_ref_sink(g_variant_builder_end(&b));
    copy=client_from_variant(invalid); g_assert_nonnull(copy);
    g_assert_cmpint(copy->device_kind,==,DEVICE_UNKNOWN); g_assert_cmpint(copy->name_source,==,NAME_NONE);
    client_free(copy);
}

/* Opt-in only, run in a fresh unshare -Urn namespace; never on the host. */
static char *kernel_run(const char *command,gboolean success) {
    GError *e=NULL; char **argv=NULL,*out=NULL;
    g_assert_true(g_shell_parse_argv(command,NULL,&argv,&e));
    gboolean ok=policy_run((const char *const*)argv,NULL,&out,&e,NULL);
    if (ok!=success) g_error("%s: %s",command,e ? e->message : "unexpected success");
    g_clear_error(&e); g_strfreev(argv); return out;
}
static void kernel_policy(void) {
    if (!g_getenv("NMCTL_KERNEL_TEST")) { g_test_skip("requires isolated unshare -Urn namespace"); return; }
    GError *e=NULL;
    g_autofree char *self=g_file_read_link("/proc/self/ns/net",&e); g_assert_no_error(e);
    const char *host=g_getenv("NMCTL_PARENT_NETNS"); g_assert_nonnull(host);
    g_assert_cmpstr(self,!=,host); g_assert_cmpuint(geteuid(),==,0);
    const char *setup[]={
        "/usr/sbin/ip link add enp2s0 type dummy", "/usr/sbin/ip link set enp2s0 up",
        "/usr/sbin/ip addr add 192.168.1.2/24 dev enp2s0",
        "/usr/sbin/ip route add default via 192.168.1.1 dev enp2s0 metric 100",
        "/usr/sbin/ip link add wlp3s0 type dummy", "/usr/sbin/ip link set wlp3s0 up",
        "/usr/sbin/ip addr add 10.42.0.1/24 dev wlp3s0",
        "/usr/sbin/ip link add wg0-mullvad type dummy", "/usr/sbin/ip link set wg0-mullvad up",
        "/usr/sbin/ip route add default dev wg0-mullvad metric 10 table 1836018789",
        "/usr/sbin/ip -4 rule add priority 95 lookup main suppress_prefixlength 0",
        "/usr/sbin/ip -4 rule add priority 96 not fwmark 0x6d6f6c65 lookup 1836018789",
        "/usr/sbin/ip -6 rule add priority 218 lookup main suppress_prefixlength 0",
        "/usr/sbin/ip -6 rule add priority 219 not fwmark 0x6d6f6c65 lookup 1836018789",NULL};
    const char *probe[]={"/usr/sbin/ip","link","show",NULL};
    if (!policy_run(probe,NULL,NULL,&e,NULL)) {
        g_test_skip(e->message); g_clear_error(&e); return;
    }
    for (guint i=0;setup[i];i++) g_free(kernel_run(setup[i],TRUE));
    g_free(kernel_run("/usr/sbin/nft add table inet mullvad",TRUE));
    g_autofree char *dir=g_dir_make_tmp("nmctl-kernel-XXXXXX",&e); g_assert_no_error(e);
    g_autofree char *journal=g_build_filename(dir,"owned",NULL);
    Policy p={.runner=policy_run,.journal=journal}; Uplink *u=fixture(); GHashTable *h=clients();
    g_assert_true(policy_probe_vpn(&p,&e)); g_assert_no_error(e); g_assert_true(p.vpn_up);
    g_assert_true(policy_apply(&p,u,h,&e)); g_assert_no_error(e);
    g_autofree char *route=kernel_run("/usr/sbin/ip -4 route get 1.1.1.1 from 10.42.0.20 iif wlp3s0 mark 0x6d6f6c65",TRUE);
    g_assert_nonnull(strstr(route,"dev enp2s0"));
    /* The same Mullvad mark on local traffic must not use our reserved table. */
    g_autofree char *local=kernel_run("/usr/sbin/ip -4 route get 1.1.1.1 mark 0x6d6f6c65",TRUE);
    g_assert_null(strstr(local,"table 42420"));
    g_hash_table_replace(h,g_strdup("wlp3s0/68:3e:26:9d:c5:b5"),POLICY_MODE_VPN);
    g_assert_true(policy_apply(&p,u,h,&e)); g_assert_no_error(e);
    g_autofree char *vpn=kernel_run("/usr/sbin/ip -4 route get 1.1.1.1 from 10.42.0.20 iif wlp3s0 mark 0x4e4d0000",TRUE);
    g_assert_nonnull(strstr(vpn,"dev wg0-mullvad"));
    g_assert_nonnull(strstr(vpn,"table 1836018789"));
    g_free(kernel_run("/usr/sbin/ip route del default dev wg0-mullvad metric 10 table 1836018789",TRUE));
    g_assert_true(policy_probe_vpn(&p,&e)); g_assert_false(p.vpn_up);
    g_assert_true(policy_apply(&p,u,h,&e)); g_assert_no_error(e);
    g_free(kernel_run("/usr/sbin/ip -4 route get 1.1.1.1 from 10.42.0.20 iif wlp3s0 mark 0x4e4d0000",FALSE));
    g_assert_true(policy_cleanup(&p,&e)); g_assert_no_error(e);
    g_autofree char *rules=kernel_run("/usr/sbin/ip -4 rule show",TRUE);
    g_assert_null(strstr(rules,"42420")); g_assert_null(strstr(rules,"42421"));
    g_assert_nonnull(strstr(rules,"95:")); g_assert_nonnull(strstr(rules,"96:"));
    g_assert_false(g_file_test(journal,G_FILE_TEST_EXISTS));
    g_hash_table_unref(h); uplink_free(u); g_rmdir(dir);
}
static void offline_devices(void) {
    g_autoptr(GHashTable) modes=g_hash_table_new(g_str_hash,g_str_equal);
    const char *mac="02:00:00:00:00:01";
    g_hash_table_insert(modes,"wifi0/02:00:00:00:00:01",POLICY_MODE_VPN);
    g_hash_table_insert(modes,"lan0/02:00:00:00:00:01",GINT_TO_POINTER(1));
    g_hash_table_insert(modes,"old0/02:00:00:00:00:01",POLICY_MODE_VPN);
    g_autoptr(GPtrArray) shares=g_ptr_array_new();
    g_autoptr(GPtrArray) stations=g_ptr_array_new(), wired=g_ptr_array_new();
    Client station={.mac=(char *)mac}, lease={.mac=(char *)mac,.wired=TRUE,.lease_valid=TRUE};
    SharedNetwork wifi={.iface="wifi0",.clients=stations}, lan={.iface="lan0",.clients=wired,.wired=TRUE};
    g_ptr_array_add(stations,&station); g_ptr_array_add(wired,&lease);
    g_ptr_array_add(shares,&wifi); g_ptr_array_add(shares,&lan);
    g_autoptr(GVariant) offline=g_variant_ref_sink(selections_offline(modes,shares));
    g_autoptr(GVariant) expected=g_variant_ref_sink(g_variant_new_parsed(
        "[('lan0','02:00:00:00:00:01','direct'),('old0','02:00:00:00:00:01','vpn')]"));
    g_assert_true(g_variant_equal(offline,expected));
    lease.neighbor_valid=TRUE;
    g_assert_true(selection_client_present(wired,mac));
    lan.clients=NULL;  /* Failed scan: its saved device cannot be offered for removal. */
    g_autoptr(GVariant) uncertain=g_variant_ref_sink(selections_offline(modes,shares));
    g_assert_cmpuint(g_variant_n_children(uncertain),==,1);
}

static void saved_uplink(void) {
    g_autofree char *dir=g_dir_make_tmp("nmctl-uplink-XXXXXX",NULL);
    g_autofree char *path=g_build_filename(dir,"uplink.ini",NULL);
    g_autoptr(GError) error=NULL;
    g_autofree char *initial=interface_preference_load(path,"Uplink","eth1",&error);
    g_assert_no_error(error); g_assert_cmpstr(initial,==,"eth1");
    g_assert_true(interface_preference_save(path,"Uplink","wlan0",&error));
    g_assert_false(interface_preference_save(path,"Uplink","bad/iface",&error));
    g_assert_error(error,G_IO_ERROR,G_IO_ERROR_INVALID_ARGUMENT); g_clear_error(&error);
    g_autofree char *manual=interface_preference_load(path,"Uplink","eth1",&error);
    g_assert_no_error(error); g_assert_cmpstr(manual,==,"wlan0");
    g_assert_true(interface_preference_save(path,"Uplink","",&error));
    g_autofree char *automatic=interface_preference_load(path,"Uplink","eth1",&error);
    g_assert_no_error(error); g_assert_cmpstr(automatic,==,"");
    g_autofree char *vpn_path=g_build_filename(dir,"vpn.ini",NULL);
    g_assert_true(interface_preference_save(vpn_path,"VPN","wg1",&error));
    g_assert_false(interface_preference_save(vpn_path,"VPN","",&error));
    g_assert_error(error,G_IO_ERROR,G_IO_ERROR_INVALID_ARGUMENT); g_clear_error(&error);
    g_autofree char *vpn=interface_preference_load(vpn_path,"VPN","wg0",&error);
    g_assert_no_error(error); g_assert_cmpstr(vpn,==,"wg1");
    g_remove(vpn_path);
    g_remove(path); g_rmdir(dir);
}
static void saved_modes(void) {
    g_autofree char *dir=g_dir_make_tmp("nmctl-selections-XXXXXX",NULL);
    g_autofree char *path=g_build_filename(dir,"devices.ini",NULL);
    g_autoptr(GError) error=NULL;
    g_autoptr(GHashTable) modes=selections_load(path,&error); g_assert_no_error(error);
    g_assert_cmpuint(g_hash_table_size(modes),==,0);
    g_hash_table_insert(modes,g_strdup("LAN0/02:11:22:33:44:55"),POLICY_MODE_VPN);
    g_hash_table_insert(modes,g_strdup("wlan0/02:aa:bb:cc:dd:ee"),GINT_TO_POINTER(1));
    g_assert_true(selections_save(path,modes,&error)); g_assert_no_error(error);
    g_autoptr(GHashTable) loaded=selections_load(path,&error); g_assert_no_error(error);
    g_assert_true(g_hash_table_lookup(loaded,"LAN0/02:11:22:33:44:55")==POLICY_MODE_VPN);
    g_assert_true(g_hash_table_lookup(loaded,"wlan0/02:aa:bb:cc:dd:ee")==GINT_TO_POINTER(1));
    g_hash_table_insert(modes,g_strdup("bad/key"),GINT_TO_POINTER(1));
    g_assert_false(selections_save(path,modes,&error)); g_clear_error(&error);
    g_autoptr(GHashTable) preserved=selections_load(path,&error); g_assert_no_error(error);
    g_assert_cmpuint(g_hash_table_size(preserved),==,2);
    g_assert_true(g_file_set_contents(path,"[LAN0/02:11:22:33:44:55]\nMode=invalid\n",-1,NULL));
    g_assert_null(selections_load(path,&error)); g_assert_error(error,G_IO_ERROR,G_IO_ERROR_INVALID_DATA); g_clear_error(&error);
    g_remove(path); g_rmdir(dir);
}
static void usable_ipv4(void) {
    Client *c=g_new0(Client,1);
    client_add_address(c,"10.42.0.112",FALSE); /* DHCP alone is insufficient. */
    g_autoptr(GPtrArray) lease=client_ipv4_neighbors(c);
    g_assert_cmpuint(lease->len,==,0);
    client_add_address(c,"fe80::1234",TRUE);
    g_autoptr(GPtrArray) v6=client_ipv4_neighbors(c);
    g_assert_cmpuint(v6->len,==,0);
    client_add_address(c,"10.42.0.112",TRUE);
    g_autoptr(GPtrArray) v4=client_ipv4_neighbors(c);
    g_assert_cmpuint(v4->len,==,1); g_assert_cmpstr(v4->pdata[0],==,"10.42.0.112");
    g_free(c->neighbor_addresses); c->neighbor_addresses=g_strdup("bad, 0.0.0.0, 127.0.0.1, 255.255.255.255, 224.0.0.1");
    g_autoptr(GPtrArray) invalid=client_ipv4_neighbors(c); g_assert_cmpuint(invalid->len,==,0);
    client_free(c);
}
int main(int argc,char **argv) {
    g_test_init(&argc,&argv,NULL);
    g_test_add_func("/nmctl/usable-ipv4",usable_ipv4);
    g_test_add_func("/nmctl/saved-modes",saved_modes);
    g_test_add_func("/nmctl/saved-uplink",saved_uplink);
    g_test_add_func("/nmctl/vpn-interfaces",vpn_interfaces);
    g_test_add_func("/nmctl/offline-devices",offline_devices);
    g_test_add_func("/nmctl/vendor-prefixes",vendor_prefixes);
    g_test_add_func("/nmctl/identity-mac",identity_mac);
    g_test_add_func("/nmctl/identity-names",identity_names);
    g_test_add_func("/nmctl/identity-variant",identity_variant);
    g_test_add_func("/nmctl/shared-snapshot-names",shared_snapshot_names);
    g_test_add_func("/nmctl/empty-policy-sets",empty_policy_sets);
    g_test_add_func("/nmctl/mullvad-priority",mullvad_priority);
    g_test_add_func("/nmctl/mullvad-early-rules",mullvad_early_rules);
    g_test_add_func("/nmctl/mullvad-rule-impostors",mullvad_rule_impostors);
    g_test_add_func("/nmctl/legacy-priority-recovery",legacy_priority_recovery);
    g_test_add_func("/nmctl/request-diagnostics",request_diagnostics);
    g_test_add_func("/nmctl/route-status",route_status);
    g_test_add_func("/nmctl/route-live-sets",route_live_sets);
    g_test_add_func("/nmctl/route-actions",route_actions);
    g_test_add_func("/nmctl/kernel-policy",kernel_policy);
    g_test_add_func("/nmctl/validation",validation); g_test_add_func("/nmctl/scripts",scripts);
    g_test_add_func("/nmctl/transactions",transactions); g_test_add_func("/nmctl/rollback",rollback);
    g_test_add_func("/nmctl/cleanup-retry",cleanup_retry);
    g_test_add_func("/nmctl/update-failure",update_failure); g_test_add_func("/nmctl/vpn-probe",vpn_probe); g_test_add_func("/nmctl/runner",runner);
    g_test_add_func("/nmctl/shared-interfaces",shared_interfaces);
    g_test_add_func("/nmctl/wired-discovery",wired_discovery);
    g_test_add_func("/nmctl/accounting-data",accounting_data);
    g_test_add_func("/nmctl/accounting-transactions",accounting_transactions);
    g_test_add_func("/nmctl/mdns-names",mdns_names);
    return g_test_run();
}
