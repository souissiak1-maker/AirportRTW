#!/usr/bin/env python3
"""Check RSN advertisement and the RTW89 station's negotiated PMF state."""
from pathlib import Path
import subprocess,tempfile
root=Path(__file__).resolve().parents[1]
s=(root/'rtw80211/openbsd/net80211/ieee80211_output.c').read_text()
a=s.index('ieee80211_add_rsn_body(u_int8_t *frm,');fn=s[a:s.index('\n}\n',a)+3]
hal = (root / 'rtw/hal_rtw89/RTWCore89.cpp').read_text()


def software_path(signature):
    """Exercise the production callbacks up to the hardware key path."""
    start = hal.index(signature)
    end = hal.index('    auto *sc = static_cast<struct rtw89_softc', start)
    return hal[start:end]


fixture=r'''
#include <cerrno>
#include <cassert>
#include <cstdlib>
#include <cstring>
#include <cstdint>
using u_int8_t=uint8_t;using u_int16_t=uint16_t;
#define MICROSOFT_OUI ((const uint8_t*)"\x00\x50\xf2")
#define IEEE80211_OUI ((const uint8_t*)"\x00\x0f\xac")
#define LE_WRITE_2(p,v) do{(p)[0]=(v)&255;(p)[1]=((v)>>8)&255;}while(0)
#define IEEE80211_C_MFP 1
#define IEEE80211_F_MFPR 1
#define IEEE80211_F_PBAR 2
#define IEEE80211_NODE_PMKID 1
#define IEEE80211_PMKID_LEN 16
#define IEEE80211_RSNCAP_PTKSA_RCNT_MASK 0x000c
#define IEEE80211_RSNCAP_GTKSA_RCNT_MASK 0x0030
#define IEEE80211_RSNCAP_MFPC 0x0080
#define IEEE80211_RSNCAP_MFPR 0x0040
#define IEEE80211_RSNCAP_PBAC 0x1000
enum {IEEE80211_CIPHER_USEGROUP=1,IEEE80211_CIPHER_WEP40=2,IEEE80211_CIPHER_TKIP=4,IEEE80211_CIPHER_CCMP=8,IEEE80211_CIPHER_WEP104=16,IEEE80211_CIPHER_BIP=32};
enum {IEEE80211_AKM_8021X=1,IEEE80211_AKM_PSK=2,IEEE80211_AKM_SHA256_8021X=4,IEEE80211_AKM_SHA256_PSK=8,IEEE80211_AKM_SAE=16};
struct ieee80211com {unsigned ic_caps=1,ic_flags=0,ic_rsngroupmgmtcipher=IEEE80211_CIPHER_BIP;};
struct ieee80211_node {unsigned ni_rsngroupcipher=IEEE80211_CIPHER_TKIP,ni_rsnciphers=IEEE80211_CIPHER_CCMP,ni_rsnakms=IEEE80211_AKM_PSK,ni_rsncaps=0,ni_flags=0;uint8_t ni_pmkid[16]={};};
static void panic(const char*){abort();}
static void check_rtw89_pmf();
uint8_t*
'''+fn+r'''
int main(){
 check_rtw89_pmf();
 ieee80211com ic;ieee80211_node ni;uint8_t buf[256]={};
 const uint8_t baseline[]={1,0,0,15,172,2,1,0,0,15,172,4,1,0,0,15,172,2,0,0};
 auto end=ieee80211_add_rsn_body(buf,&ic,&ni,0);
 assert(end-buf==20&&!memcmp(buf,baseline,20));
 ni.ni_rsncaps=IEEE80211_RSNCAP_MFPC;
 end=ieee80211_add_rsn_body(buf,&ic,&ni,0);assert(end-buf==26&&buf[18]==0x80&&buf[25]==6);
 ni.ni_rsncaps=0;ic.ic_flags=IEEE80211_F_MFPR;
 end=ieee80211_add_rsn_body(buf,&ic,&ni,0);assert(end-buf==26&&buf[18]==0xc0);
 ic.ic_flags=0;ni.ni_rsngroupcipher=IEEE80211_CIPHER_CCMP;ni.ni_rsnakms=IEEE80211_AKM_SAE;
 end=ieee80211_add_rsn_body(buf,&ic,&ni,0);assert(end-buf==26&&buf[17]==8&&buf[18]==0x80);
 ni.ni_rsnakms=IEEE80211_AKM_PSK;
 end=ieee80211_add_rsn_body(buf,&ic,&ni,0);assert(end-buf==26&&buf[18]==0x80);
 ni.ni_rsngroupcipher=IEEE80211_CIPHER_TKIP;
 end=ieee80211_add_rsn_body(buf,&ic,&ni,1);assert(end-buf==18&&buf[3]==0x50&&buf[4]==0xf2);
 ni.ni_flags=IEEE80211_NODE_PMKID;
 end=ieee80211_add_rsn_body(buf,&ic,&ni,0);assert(end-buf==38&&buf[20]==1);
}
'''

fixture += r'''
namespace rtw89 {
enum {
    IEEE80211_M_STA = 1, IEEE80211_NODE_RXMGMTPROT = 0x20,
    IEEE80211_NODE_TXMGMTPROT = 0x40, IEEE80211_NODE_MFP = 0x80,
    IEEE80211_KEY_GROUP = 1, IEEE80211_KEY_SWCRYPTO = 0x80
};
struct ieee80211_key {
    unsigned k_cipher = IEEE80211_CIPHER_CCMP, k_flags = 0;
    void *k_priv = nullptr;
};
struct ieee80211_node {
    unsigned ni_flags = IEEE80211_NODE_MFP;
    ieee80211_key ni_pairwise_key;
};
struct ieee80211com {
    ieee80211_node *ic_bss;
    unsigned ic_opmode = IEEE80211_M_STA, ic_caps = IEEE80211_C_MFP;
    bool ic_sae_enabled = false;
};
static int install_result;
static int ieee80211_set_key(ieee80211com *, ieee80211_node *, ieee80211_key *k) {
    if (install_result) return install_result;
    k->k_flags |= IEEE80211_KEY_SWCRYPTO;
    k->k_priv = k;
    return 0;
}
static void ieee80211_delete_key(ieee80211com *, ieee80211_node *, ieee80211_key *k) {
    *k = {};
}
namespace RTWCore89 {
    int setKey(ieee80211com *, ieee80211_node *, ieee80211_key *);
    void deleteKey(ieee80211com *, ieee80211_node *, ieee80211_key *);
}
''' + software_path('int RTWCore89::setKey(') + r'''
    return ENOTSUP;
}
''' + software_path('void RTWCore89::deleteKey(') + r'''
    abort();
}
}

static void check_rtw89_pmf() {
    using namespace rtw89::RTWCore89;
    rtw89::ieee80211_node bss, other;
    rtw89::ieee80211com ic{&bss};
    auto *ptk = &bss.ni_pairwise_key;
    const unsigned initial = bss.ni_flags;
    const unsigned active = initial | rtw89::IEEE80211_NODE_RXMGMTPROT |
        rtw89::IEEE80211_NODE_TXMGMTPROT;

    rtw89::install_result = ENOMEM;
    assert(setKey(&ic, &bss, ptk) == ENOMEM && bss.ni_flags == initial);
    rtw89::install_result = 0;
    assert(setKey(&ic, &other, &other.ni_pairwise_key) == 0);
    assert(other.ni_flags == initial && bss.ni_flags == initial);
    rtw89::ieee80211_key group{IEEE80211_CIPHER_CCMP, rtw89::IEEE80211_KEY_GROUP};
    assert(setKey(&ic, &bss, &group) == 0 && bss.ni_flags == initial);
    assert(setKey(&ic, &bss, ptk) == 0 && bss.ni_flags == active);
    deleteKey(&ic, &bss, &group);
    assert(bss.ni_flags == active);
    deleteKey(&ic, &bss, ptk);
    assert(bss.ni_flags == initial);

    // SAE alone selects software CCMP but does not establish negotiation.
    ic.ic_sae_enabled = true;
    bss.ni_flags = 0;
    assert(setKey(&ic, &bss, ptk) == 0 && bss.ni_flags == 0);
}
'''
with tempfile.TemporaryDirectory() as tmp:
 p=Path(tmp)/'test.cpp';p.write_text(fixture);exe=Path(tmp)/'test'
 subprocess.run(['xcrun','clang++','-std=c++14','-Wall','-Wextra','-Werror','-fsanitize=address,undefined',str(p),'-o',str(exe)],check=True)
 subprocess.run([str(exe)],check=True)
print('PASS: legacy RSN bytes, required PMF, SAE, AES peers, WPA1, PMKID and RTW89 PMF key lifetime')
