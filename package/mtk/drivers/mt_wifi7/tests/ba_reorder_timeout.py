#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise ba_reorder_timeout_Exec() across invalid and halting BA entries."""
from pathlib import Path
import subprocess
import sys
import tempfile

src = (Path(sys.argv[1]) / "mt_wifi/common/ba_action.c").read_text()
start = src.index("VOID ba_reorder_timeout_Exec(")
fn = src[start:src.index("\n}", start) + 2]

pre = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef void VOID, *PVOID;
typedef int INT;
typedef unsigned char UCHAR;
typedef unsigned int UINT32;

#define IN
#define MAX_LEN_OF_BA_REC_TABLE 8
#define ENTRY_NONE 0
#define ENTRY_CLIENT 1
#define DELBA_POSTPONE 2
#define DBG_CAT_PROTO 0
#define CATPROTO_BA 0
#define DBG_LVL_ERROR 1
#define DBG_LVL_WARN 2
#define DBG_LVL_INFO 4
#define fRTMP_ADAPTER_HALT_IN_PROGRESS (1U << 0)
#define fRTMP_ADAPTER_NIC_NOT_EXIST (1U << 1)
#define READ_ONCE(x) (x)
#define IS_VALID_ENTRY(x) ((x) != NULL && (x)->EntryType != ENTRY_NONE)
#define IS_BA_WAITING(x) ((x) && (x)->WaitWM == 1)
#define RTMP_TEST_FLAG(ad, f) (((ad)->Flags & (f)) != 0)

enum REC_BLOCKACK_STATUS {
	Recipient_NONE = 0,
	Recipient_USED,
	Recipient_HandleRes,
	Recipient_Initialization,
	Recipient_Established,
	Recipient_Offload,
};

typedef struct { int v; } atomic_t;
static inline void atomic_set(atomic_t *a, int v) { a->v = v; }

typedef struct _RTMP_ADAPTER {
	UINT32 Flags;
} RTMP_ADAPTER;

typedef struct _MAC_TABLE_ENTRY {
	int EntryType;
	RTMP_ADAPTER *pAd;
} MAC_TABLE_ENTRY;

struct BA_REC_ENTRY {
	MAC_TABLE_ENTRY *pEntry;
	enum REC_BLOCKACK_STATUS REC_BA_Status;
	UCHAR Postpone_Action;
	UCHAR WaitWM;
	int flushed;
};

struct ba_control {
	atomic_t SetFlushTimer;
	struct BA_REC_ENTRY BARecEntry[MAX_LEN_OF_BA_REC_TABLE];
};

static int log_count;
static int log_levels[8];

#define MTWF_DBG(ad, cat, sub, lvl, fmt, ...) do { \
	(void)(ad); (void)(cat); (void)(sub); \
	assert(log_count < 8); \
	log_levels[log_count++] = (lvl); \
} while (0)

static void ba_flush_reordering_timeout_mpdus(RTMP_ADAPTER *pAd, struct BA_REC_ENTRY *pBAEntry)
{
	assert(pAd != NULL);
	assert((pAd->Flags & (fRTMP_ADAPTER_HALT_IN_PROGRESS | fRTMP_ADAPTER_NIC_NOT_EXIST)) == 0);
	pBAEntry->flushed++;
	if (pBAEntry->REC_BA_Status == Recipient_Offload)
		pBAEntry->pEntry->pAd = pAd;
}
"""

post = r"""
int main(void)
{
	RTMP_ADAPTER ad_ok = {0};
	RTMP_ADAPTER ad_halt = {fRTMP_ADAPTER_HALT_IN_PROGRESS};
	RTMP_ADAPTER ad_gone = {fRTMP_ADAPTER_NIC_NOT_EXIST};
	MAC_TABLE_ENTRY sta_none = {ENTRY_NONE, &ad_ok};
	MAC_TABLE_ENTRY sta_halt = {ENTRY_CLIENT, &ad_halt};
	MAC_TABLE_ENTRY sta_gone = {ENTRY_CLIENT, &ad_gone};
	MAC_TABLE_ENTRY sta_null_ad = {ENTRY_CLIENT, NULL};
	MAC_TABLE_ENTRY sta_ok_1 = {ENTRY_CLIENT, &ad_ok};
	MAC_TABLE_ENTRY sta_ok_2 = {ENTRY_CLIENT, &ad_ok};
	struct ba_control ctl;

	/* Null FunctionContext must be a safe no-op. */
	ba_reorder_timeout_Exec(NULL, NULL, NULL, NULL);
	assert(log_count == 0);

	memset(&ctl, 0, sizeof(ctl));
	ctl.SetFlushTimer.v = 1;

	/* Slot 0: Initialization (< Recipient_Established) -> ignored. */
	ctl.BARecEntry[0].REC_BA_Status = Recipient_Initialization;
	ctl.BARecEntry[0].pEntry = &sta_ok_1;

	/* Slot 1: RRO offload awaiting DELBA completion with ENTRY_NONE -> INFO & continue. */
	ctl.BARecEntry[1].REC_BA_Status = Recipient_Offload;
	ctl.BARecEntry[1].pEntry = &sta_none;
	ctl.BARecEntry[1].Postpone_Action = DELBA_POSTPONE;

	/* Slot 2: Unexpected NULL pEntry -> WARN & continue. */
	ctl.BARecEntry[2].REC_BA_Status = Recipient_Established;
	ctl.BARecEntry[2].pEntry = NULL;

	/* Slot 3: Halting adapter -> skipped. */
	ctl.BARecEntry[3].REC_BA_Status = Recipient_Established;
	ctl.BARecEntry[3].pEntry = &sta_halt;

	/* Slot 4: Active Recipient_Established -> flushed. */
	ctl.BARecEntry[4].REC_BA_Status = Recipient_Established;
	ctl.BARecEntry[4].pEntry = &sta_ok_1;

	/* Slot 5: Active Recipient_Offload -> flushed. */
	ctl.BARecEntry[5].REC_BA_Status = Recipient_Offload;
	ctl.BARecEntry[5].pEntry = &sta_ok_2;

	/* Slot 6: Removed adapter -> skipped. */
	ctl.BARecEntry[6].REC_BA_Status = Recipient_Offload;
	ctl.BARecEntry[6].pEntry = &sta_gone;

	/* Slot 7: NULL pAd -> skipped. */
	ctl.BARecEntry[7].REC_BA_Status = Recipient_Established;
	ctl.BARecEntry[7].pEntry = &sta_null_ad;

	ba_reorder_timeout_Exec(NULL, &ctl, NULL, NULL);

	assert(ctl.SetFlushTimer.v == 0);
	assert(log_count == 2);
	assert(log_levels[0] == DBG_LVL_INFO);
	assert(log_levels[1] == DBG_LVL_WARN);
	assert(ctl.BARecEntry[0].flushed == 0);
	assert(ctl.BARecEntry[1].flushed == 0);
	assert(ctl.BARecEntry[2].flushed == 0);
	assert(ctl.BARecEntry[3].flushed == 0);
	assert(ctl.BARecEntry[4].flushed == 1);
	assert(ctl.BARecEntry[5].flushed == 1);
	assert(ctl.BARecEntry[6].flushed == 0);
	assert(ctl.BARecEntry[7].flushed == 0);
	printf("ok - ba_reorder_timeout_Exec continues across invalid and halting entries\n");
	return 0;
}
"""

with tempfile.TemporaryDirectory() as td:
    cfile = Path(td) / "test.c"
    exe = Path(td) / "test"
    cfile.write_text(pre + "\n" + fn + "\n" + post)
    subprocess.run(["gcc", "-O2", "-Wall", "-Wextra", "-Wno-unused-parameter", "-Werror", str(cfile), "-o", str(exe)], check=True)
    subprocess.run([str(exe)], check=True)
