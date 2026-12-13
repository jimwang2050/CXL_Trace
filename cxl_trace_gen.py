#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""cxl_trace_gen.py —— CXL 3.2 事务流 trace 生成 / 校验器（教学用最小实现）

    python3 cxl_trace_gen.py list
    python3 cxl_trace_gen.py gen hdm_db --out trace.jsonl
    python3 cxl_trace_gen.py check trace.jsonl

设计原则：
  1) 事件是唯一事实来源；时间戳由“分段延迟模型”累加得到，可整体标定。
  2) 生成器只产生协议上合法的骨架；合法性由 check() 独立复核。
  3) 字段命名与 §7.2 位宽矩阵一一对应，可直接换成真实抓包的解析结果。
"""
from dataclasses import dataclass, asdict, replace
from typing import List, Optional
import argparse
import json
import sys


# ---------------------------------------------------------------- 延迟模型 --
# @@B:model
@dataclass
class Lat:
    """全部为 ns，按实现标定；默认值只保证量级合理。"""
    ser: float = 2.0      # 单条消息的序列化
    prop: float = 8.0     # 单程链路传播（含 1 跳交换机）
    dev_q: float = 10.0   # 设备排队 + HDM 译码
    media: float = 55.0   # media 访问（行命中量级）
    snoop: float = 25.0   # 主机内部 snoop 往返
    bi: float = 30.0      # 一次 BISnp 往返
    host_q: float = 6.0   # 主机侧排队


# ------------------------------------------------------------------ 事件 ----
@dataclass
class Ev:
    t: float
    ch: str                 # D2H.Req / H2D.Rsp / M2S.Req / S2M.DRS / ...
    op: str
    addr: str = ""          # HPA
    dpa: str = ""           # 设备内部地址
    tag: str = ""           # CXL.mem tracker（MemRdFwd 时是 CQID）
    cqid: str = ""          # CXL.cache 设备侧 tracker
    uqid: str = ""          # 主机侧缓冲区
    bi: str = ""            # BI-ID（HDM-DB 的探测事务标识）
    bitag: str = ""         # BITag（BISnp 与 BIRsp 配对用）
    ep: str = ""            # 端点：self / host / peer
    txn: str = ""           # 事务标签（同一事务共享）
    state: str = ""         # M / E / S / I
    meta: str = ""          # Meta0-State
    devload: str = ""       # 00b..11b
    ld: Optional[int] = None
    flit: str = "256B"      # 68B / 256B / PBR
    version: str = ""  # 由 monitor 提供的数据版本证据
    scope: str = ""
    need_ndr: bool = False
    note: str = ""

    def as_json(self) -> str:
        d = {k: v for k, v in asdict(self).items() if v not in ("", None)}
        if d.get("flit") == "256B":      # 默认值不写进 trace
            d.pop("flit")
        d["t"] = round(self.t, 1)
        return json.dumps(d, ensure_ascii=False)


# @@E:model
HPA_X = "0x3f2a1c40"
HPA_Y = "0x3f2a1c80"
HPA_H = "0x8000_0000"


# @@B:gen
class Gen:
    """把“语义顺序”翻译成带时间戳的事件序列。"""

    def __init__(self, lat: Optional[Lat] = None) -> None:
        self.l = lat or Lat()

    # -- 时间基元 ----------------------------------------------------------
    def _oneway(self) -> float:
        return self.l.ser + self.l.prop

    def _dev(self) -> float:
        return self.l.dev_q + self.l.media

    # -- 流程 --------------------------------------------------------------
    def hdm_h_read(self) -> List[Ev]:
        """HDM-H 读：纯读只回数据（DRS），没有 Cmp。"""
        t = self.l.host_q
        e = [Ev(t, "M2S.Req", "MemRd", HPA_H, tag="0x1f", ld=2, devload="01b",
                note="纯读：无 SnpType · 64B · HA 分配 Tag")]
        t += self._oneway()
        e.append(Ev(t, "Dev.Int", "Decode", HPA_H, dpa="0x01a3_0000",
                    note="HDM Decoder: HPA -> DPA"))
        t += self._dev()
        e.append(Ev(t, "Dev.Int", "Read", HPA_H, dpa="0x01a3_0000",
                    note="media 读 64B（不上链）"))
        t += self._oneway()
        e.append(Ev(t, "S2M.DRS", "MemData", tag="0x1f", devload="01b", ld=2,
                    note="纯读的唯一完成：只有数据，无 NDR"))
        return e

    def hdm_h_write(self) -> List[Ev]:
        """HDM-H 写：必须回 Cmp；Cmp 只表示协议完成。"""
        t = self.l.host_q
        e = [Ev(t, "M2S.RwD", "MemWr", HPA_H, tag="0x20", ld=2,
                note="整行 64B 写 + Tag，无回读")]
        t += self._dev()
        e.append(Ev(t, "Dev.Int", "Write", HPA_H, dpa="0x01a3_0000",
                    note="设备侧完成写（内部）"))
        t += self._oneway()
        e.append(Ev(t, "S2M.NDR", "Cmp", tag="0x20", ld=2,
                    note="同一 Tag 的完成，非持久化承诺"))
        return e

    def hdm_db_read(self) -> List[Ev]:
        """HDM-DB 设备读：主机持 clean 副本 -> BISnp -> BIRspI -> 本地读。"""
        t = 0.0
        e = [Ev(t, "Dev.Int", "SF.Lookup", HPA_X,
                note="RdAny 查 SF：Hit，主机持 S 副本；最新数据在 media")]
        t += 2.0
        e.append(Ev(t, "S2M.BISnp", "BISnpData", HPA_X, bi="0x3", bitag="0x51",
                    note="clean 副本：只降级不回写"))
        t += self._oneway() + self.l.snoop + self._oneway()
        e.append(Ev(t, "M2S.BIRsp", "BIRspI", HPA_X, bi="0x3", bitag="0x51",
                    note="同 BI-ID/BITag：S->I 闭环"))
        t += 2.0
        e.append(Ev(t, "Dev.Int", "Read", HPA_X, dpa="0x02b1_0000",
                    note="读本地 media（最新数据在此）"))
        t += self._dev()
        e.append(Ev(t, "Dev.Int", "Fill", HPA_X, state="E",
                    note="Dev$ 填充 E，BI 事务释放"))
        return e

    # @@E:gen
    def hdm_d_read(self) -> List[Ev]:
        """HDM-D 设备读（Host Bias）：D2H.Req -> MemRdFwd(Tag=CQID) -> 本地读。"""
        t = 0.0
        e = [Ev(t, "Dev.Int", "Bias.Lookup", HPA_X, note="Bias = Host：必须先问主机")]
        t += 2.0
        e.append(Ev(t, "D2H.Req", "RdAny", HPA_X, cqid="0x40", note="占主机 CQID=0x40"))
        t += self._oneway() + self.l.host_q + self.l.snoop
        e.append(Ev(t, "M2S.Req", "MemRdFwd", HPA_X, tag="0x40", meta="Meta0=I",
                    note="Tag=CQID：放行，不含数据"))
        t += self._oneway()
        e.append(Ev(t, "Dev.Int", "Read", HPA_X, dpa="0x02b1_0000",
                    note="按 DPA 读本地 memory（数据源是设备侧）"))
        t += self._dev()
        e.append(Ev(t, "Dev.Int", "Fill", HPA_X, state="E",
                    note="Dev$ 填充，CQID 0x40 释放"))
        return e

    def sf_victim(self) -> List[Ev]:
        """SF 满 -> BISnpInv Y -> 主机回写 -> BIRspI -> 才允许 SF Alloc X。"""
        t = self.l.host_q
        e = [Ev(t, "M2S.Req", "MemRd", HPA_X, tag="0x30", need_ndr=True,
                note="目标行 X，等 Cmp-E + 数据")]
        t += self._oneway()
        e.append(Ev(t, "Dev.Int", "SF.Lookup", HPA_X, note="SF Miss X 且 SF 已满"))
        t += 2.0
        e.append(Ev(t, "S2M.BISnp", "BISnpInv", HPA_Y, bi="0x3", bitag="0x52",
                    note="victim Y：要求失效"))
        t += self._oneway() + self.l.snoop
        e.append(Ev(t, "M2S.RwD", "MemWr", HPA_Y, tag="0x31", state="I",
                    note="主机持有 Y:M，必须先回写脏数据"))
        t += self._oneway() + self._dev()
        e.append(Ev(t, "S2M.NDR", "Cmp", tag="0x31", note="Y 的写完成（与 X 无关）"))
        t += self._oneway()
        e.append(Ev(t, "M2S.BIRsp", "BIRspI", HPA_Y, bi="0x3", bitag="0x52",
                    note="同 BI 闭环：Y 探测结束"))
        t += 2.0
        e.append(Ev(t, "Dev.Int", "SF.Alloc", HPA_X, note="表项腾出，Alloc X"))
        t += self._dev()
        e.append(Ev(t, "S2M.NDR", "Cmp-E", HPA_X, tag="0x30", state="E",
                    note="X 取得 E 所有权"))
        e.append(Ev(t + 1.0, "S2M.DRS", "MemData", HPA_X, tag="0x30",
                    note="X 的数据，与 Cmp-E 顺序不保证"))
        return e

    def bias_flip(self) -> List[Ev]:
        """Host -> Device 偏向翻转：RdOwnNoData + MemRdFwd。"""
        t = 0.0
        e = [Ev(t, "Dev.Int", "Policy", HPA_X, note="预判长期本地访问，发起 flip")]
        t += 2.0
        e.append(Ev(t, "D2H.Req", "RdOwnNoData", HPA_X, cqid="0x60",
                    note="只要所有权，不要数据"))
        t += self._oneway() + self.l.host_q + self.l.snoop
        e.append(Ev(t, "M2S.Req", "MemRdFwd", HPA_X, tag="0x60",
                    note="Tag=CQID：Fwd 到达 = 所有权到手"))
        t += 2.0
        e.append(Ev(t, "Dev.Int", "Bias.Write", HPA_X,
                    note="Bias[X] := Device，CQID 0x60 释放"))
        return e

    def bias_device_hit(self) -> List[Ev]:
        """Device Bias 下设备本地访问：整条 trace 没有线上消息。"""
        t = 0.0
        e = [Ev(t, "Dev.Int", "Bias.Lookup", HPA_X, txn="本地访问", note="Bias[X]=Device：设备说了算")]
        t += 2.0
        e.append(Ev(t, "Dev.Int", "Hit", HPA_X, dpa="0x02b1_0000", txn="本地访问",
                    note="Dev$ 命中，数据在本地"))
        t += 1.0
        e.append(Ev(t, "Dev.Int", "Write", HPA_X, dpa="0x02b1_0000", state="M",
                    txn="本地访问", note="本地写回，仍为 M"))
        return e

    def bias_flip_back(self) -> List[Ev]:
        """主机访问 Device-Bias 行：设备就地服务并把 Bias 翻回 Host。"""
        t = self.l.host_q
        e = [Ev(t, "M2S.Req", "MemRd", HPA_X, tag="0x80", txn="X 读",
                note="主机读 Dev-Bias 的行")]
        t += self._oneway()
        e.append(Ev(t, "Dev.Int", "Bias.Lookup", HPA_X, txn="X 读",
                    note="Bias=Device：主机副本无效"))
        t += 1.0
        e.append(Ev(t, "Dev.Int", "Hit", HPA_X, dpa="0x02b1_0000", txn="X 读",
                    note="数据在 Dev$（或 media）"))
        t += 2.0
        e.append(Ev(t, "Dev.Int", "Bias.Write", HPA_X, txn="回翻",
                    note="Bias[X] := Host，主机副本有效"))
        t += self._oneway()
        e.append(Ev(t, "S2M.DRS", "MemData", tag="0x80", txn="X 读", note="数据回主机，Tag 相同"))
        return e

    def cache_rd_own(self) -> List[Ev]:
        """CXL.cache：requester 用 CQID、peer 用 UQID -> GO-E + Data。"""
        t = 0.0
        e = [Ev(t, "Dev.Int", "Alloc", HPA_X, cqid="0x2a", note="Dev$ miss，分配 CQID")]
        t += 2.0
        e.append(Ev(t, "D2H.Req", "RdOwn", HPA_X, cqid="0x2a", ep="self",
                    note="requester = 本设备"))
        t += self._oneway() + self.l.host_q
        e.append(Ev(t, "H2D.Req", "SnpInv", HPA_X, uqid="0x11", ep="host",
                    note="HA -> peer，分配 UQID=0x11"))
        t += self.l.snoop
        e.append(Ev(t, "D2H.Rsp", "RspIFwdM", HPA_X, uqid="0x11", state="M", ep="peer",
                    note="peer 交出脏数据（按 UQID）"))
        e.append(Ev(t + 1.0, "D2H.Data", "Data", HPA_X, uqid="0x11", ep="peer",
                    note="peer 脏数据，同 UQID"))
        t += self.l.host_q
        e.append(Ev(t, "H2D.Rsp", "GO-E", HPA_X, cqid="0x2a", state="E", ep="host",
                    note="GO 按 CQID 回 requester"))
        e.append(Ev(t + 1.0, "H2D.Data", "Data", HPA_X, cqid="0x2a", ep="host",
                    note="数据按 CQID（与 GO 可乱序）"))
        t += 2.0
        e.append(Ev(t, "Dev.Int", "Fill", HPA_X, state="E",
                    note="GO 与数据齐备，CQID 释放"))
        return e

    def hdm_db_dirty(self) -> List[Ev]:
        """HDM-DB 脏副本：探测要数据 -> 主机回写 -> Cmp -> BIRspI。"""
        t = 0.0
        e = [Ev(t, "Dev.Int", "SF.Lookup", HPA_X, txn="BI",
                note="RdAny 查 SF：Hit，主机持 M（媒体是旧值）")]
        t += 2.0
        e.append(Ev(t, "S2M.BISnp", "BISnpData", HPA_X, bi="0x4", bitag="0x61", txn="BI",
                    note="要数据：主机必须回写"))
        t += self._oneway() + self.l.snoop
        e.append(Ev(t, "M2S.RwD", "MemWr", HPA_X, tag="0x41", txn="回写",
                    note="64B 脏数据回写"))
        t += self._dev()
        e.append(Ev(t, "S2M.NDR", "Cmp", tag="0x41", txn="回写", note="回写完成"))
        t += self._oneway()
        e.append(Ev(t, "M2S.BIRsp", "BIRspI", HPA_X, bi="0x4", bitag="0x61", txn="BI",
                    note="主机降 I，探测闭环"))
        t += 2.0
        e.append(Ev(t, "Dev.Int", "Read", HPA_X, dpa="0x02b1_0000", txn="X 读",
                    note="media 现在是最新值"))
        t += self._dev()
        e.append(Ev(t, "Dev.Int", "Fill", HPA_X, state="E", txn="X 读", note="Dev$ 填充 E"))
        return e

    def cache_evict_clean(self) -> List[Ev]:
        """CleanEvict：只交还所有权，数据通道空闲。"""
        t = 0.0
        e = [Ev(t, "Dev.Int", "Evict.Pick", HPA_X, cqid="0x2c", txn="Evict",
                note="X = E（干净）：只交还所有权")]
        t += 2.0
        e.append(Ev(t, "D2H.Req", "CleanEvict", HPA_X, cqid="0x2c", txn="Evict",
                    note="0 1001b：不带数据"))
        t += self._oneway() + self.l.host_q
        e.append(Ev(t, "H2D.Rsp", "GO-WritePullDrop", HPA_X, cqid="0x2c", ep="host",
                    txn="Evict", note="主机不要数据：直接丢"))
        t += 2.0
        e.append(Ev(t, "Dev.Int", "Evict.Done", HPA_X, cqid="0x2c", txn="Evict",
                    note="CQID 释放，X 归主机"))
        return e

    def write_pull(self) -> List[Ev]:
        """DirtyEvict：WritePull 只表示收下数据，GO-I 才是所有权交还。"""
        t = 0.0
        e = [Ev(t, "Dev.Int", "Evict.Pick", HPA_X, cqid="0x2c", txn="Evict",
                note="X = M（脏）：必须交数据")]
        t += 2.0
        e.append(Ev(t, "D2H.Req", "DirtyEvict", HPA_X, cqid="0x2c", txn="Evict",
                    note="0 1010b：带脏数据"))
        t += self._oneway() + self.l.host_q
        e.append(Ev(t, "H2D.Rsp", "WritePull", HPA_X, cqid="0x2c", uqid="0x32", ep="host", txn="Evict",
                    note="0001b：主机收下数据"))
        e.append(Ev(t + 1.0, "D2H.Data", "Data", HPA_X, uqid="0x32", txn="Evict",
                    note="64B 脏数据（Bogus=0）"))
        t += self.l.host_q
        e.append(Ev(t, "H2D.Rsp", "GO-I", HPA_X, cqid="0x2c", ep="host", txn="Evict",
                    note="GO-I 才是所有权交还"))
        t += 2.0
        e.append(Ev(t, "Dev.Int", "Evict.Done", HPA_X, cqid="0x2c", txn="Evict",
                    note="CQID 释放"))
        return e

    def cache_data_first(self) -> List[Ev]:
        """同一次 RdOwn，数据比 GO 先到。"""
        t = 0.0
        e = [Ev(t, "Dev.Int", "Alloc", HPA_X, cqid="0x2a", txn="X 读", note="Dev$ miss")]
        t += 2.0
        e.append(Ev(t, "D2H.Req", "RdOwn", HPA_X, cqid="0x2a", ep="self", txn="cache 请求",
                    note="requester = 本设备"))
        t += self._oneway() + self.l.host_q
        e.append(Ev(t, "H2D.Req", "SnpInv", HPA_X, uqid="0x11", ep="host", txn="snoop",
                    note="HA -> peer，分配 UQID=0x11"))
        t += self.l.snoop
        e.append(Ev(t, "D2H.Rsp", "RspIFwdM", HPA_X, uqid="0x11", state="M", ep="peer",
                    txn="snoop", note="peer 交出脏数据"))
        e.append(Ev(t + 1.0, "D2H.Data", "Data", HPA_X, uqid="0x11", ep="peer",
                    txn="snoop", note="peer 脏数据"))
        t += 2.0
        e.append(Ev(t, "H2D.Data", "Data", HPA_X, cqid="0x2a", ep="host", txn="cache 请求",
                    note="数据先到（合法）"))
        t += 6.0
        e.append(Ev(t, "H2D.Rsp", "GO-E", HPA_X, cqid="0x2a", state="E", ep="host",
                    txn="cache 请求", note="GO 后到（同样合法）"))
        t += 2.0
        e.append(Ev(t, "Dev.Int", "Fill", HPA_X, state="E", txn="X 读",
                    note="两者齐备，CQID 释放"))
        return e

    def concurrent_id(self) -> List[Ev]:
        """两笔并发 + CQID 闭合后合法重用。"""
        t = 0.0
        e = [Ev(t, "Dev.Int", "Alloc", HPA_X, cqid="0x2a", txn="A", note="A 分配 0x2a")]
        t += 1.0
        e.append(Ev(t, "D2H.Req", "RdOwn", HPA_X, cqid="0x2a", txn="A", note="A 在途"))
        t += 1.0
        e.append(Ev(t, "Dev.Int", "Alloc", HPA_Y, cqid="0x2b", txn="B", note="B 分配 0x2b"))
        t += 1.0
        e.append(Ev(t, "D2H.Req", "RdOwn", HPA_Y, cqid="0x2b", txn="B",
                    note="B 在途（与 A 并发）"))
        t += 14.0
        e.append(Ev(t, "H2D.Rsp", "GO-E", HPA_X, cqid="0x2a", state="E", ep="host",
                    txn="A", note="A 的 GO"))
        e.append(Ev(t + 1.0, "H2D.Data", "Data", HPA_X, cqid="0x2a", ep="host", txn="A",
                    note="A 的数据"))
        t += 3.0
        e.append(Ev(t, "Dev.Int", "Fill", HPA_X, state="E", txn="A", note="A 闭合，0x2a 释放"))
        t += 2.0
        e.append(Ev(t, "D2H.Req", "RdOwn", HPA_X, cqid="0x2a", txn="C",
                    note="C 重用 0x2a（A 已闭合）"))
        t += 6.0
        e.append(Ev(t, "H2D.Rsp", "GO-E", HPA_Y, cqid="0x2b", state="E", ep="host",
                    txn="B", note="B 的 GO"))
        e.append(Ev(t + 1.0, "H2D.Data", "Data", HPA_Y, cqid="0x2b", ep="host", txn="B",
                    note="B 的数据"))
        t += 3.0
        e.append(Ev(t, "Dev.Int", "Fill", HPA_Y, state="E", txn="B", note="B 闭合"))
        t += 6.0
        e.append(Ev(t, "H2D.Rsp", "GO-E", HPA_X, cqid="0x2a", state="E", ep="host",
                    txn="C", note="C 的 GO"))
        e.append(Ev(t + 1.0, "H2D.Data", "Data", HPA_X, cqid="0x2a", ep="host", txn="C",
                    note="C 的数据"))
        t += 3.0
        e.append(Ev(t, "Dev.Int", "Fill", HPA_X, state="E", txn="C", note="C 闭合"))
        return e

    def mem_spec_rd(self) -> List[Ev]:
        """推测读：无 Tag、无线上完成；demand read 与之合并。"""
        t = self.l.host_q
        e = [Ev(t, "M2S.Req", "MemSpecRd", HPA_H,
                note="无 Tag / 无 SnpType：不收线上完成")]
        t += self._oneway()
        e.append(Ev(t, "Dev.Int", "Prefetch", HPA_H, dpa="0x01a3_0000",
                    note="内部预取起跑，可丢弃"))
        t += 24.0
        e.append(Ev(t, "M2S.Req", "MemRd", HPA_H, tag="0x70", need_ndr=True,
                    note="demand read，与在途预取合并"))
        t += 5.0
        e.append(Ev(t, "Dev.Int", "Merge", HPA_H, note="需求读接管在途预取"))
        t += self._dev()
        e.append(Ev(t, "S2M.NDR", "Cmp-E", HPA_H, tag="0x70", state="E",
                    note="只给 demand read"))
        e.append(Ev(t + 1.0, "S2M.DRS", "MemData", HPA_H, tag="0x70",
                    note="demand read 的数据"))
        return e

    FLOWS = {
        "hdm_h_read": "HDM-H 读（扩容场景最常见的两条 trace 之一）",
        "hdm_h_write": "HDM-H 写（必须回 Cmp）",
        "hdm_db_read": "HDM-DB 设备读（BISnp）",
        "hdm_d_read": "HDM-D 设备读（MemRdFwd，Host Bias）",
        "sf_victim": "SF Victim 阻塞 M2S Req",
        "bias_flip": "Bias Flip（Host→Device）",
        "bias_device_hit": "Device Bias 本地访问（零线上消息）",
        "bias_flip_back": "Bias 回翻（Device→Host）",
        "cache_rd_own": "CXL.cache RdOwn -> GO-E",
        "mem_spec_rd": "推测读 MemSpecRd",
        "hdm_db_dirty": "HDM-DB 脏副本（探测 + 回写）",
        "cache_evict_clean": "CleanEvict（只交还所有权）",
        "write_pull": "DirtyEvict / WritePull（三段式）",
        "cache_data_first": "RdOwn：Data 先于 GO",
        "concurrent_id": "并发事务 + CQID 合法重用",
    }

    INJECT_FOR = {
        "tag": ("hdm_d_read", "bias_flip"),
        "bisnp": ("hdm_d_read",),
        "flit": ("hdm_db_read", "hdm_db_dirty", "sf_victim"),
        "orphan": ("hdm_db_read", "hdm_db_dirty", "sf_victim"),
        "dup": ("hdm_db_read", "hdm_db_dirty", "sf_victim"),
        "idreuse": ("cache_rd_own", "cache_data_first", "concurrent_id"),
    }

    def build(self, flow: str, inject: str = "none") -> List[Ev]:
        evs = getattr(self, flow)()
        if inject == "tag":          # 故意把 MemRdFwd 的 Tag 写成 mem 层 Tag
            for e in evs:
                if e.op == "MemRdFwd":
                    e.tag = "0x91"
        elif inject == "bisnp":      # 故意在 HDM-D 区域塞一条 BISnp
            evs.insert(1, Ev(1.0, "S2M.BISnp", "BISnpData", HPA_X,
                             note="注入错误：HDM-D 区域不该有 BISnp"))
        elif inject == "flit":       # 68B Flit 下出现 BISnp
            for e in evs:
                if e.ch == "S2M.BISnp":
                    e.flit = "68B"
        elif inject == "orphan":     # 删掉所有 BISnp -> 孤立 BIRsp
            evs = [e for e in evs if e.ch != "S2M.BISnp"]
        elif inject == "dup":        # 重复 BIRsp
            for i, e in enumerate(evs):
                if e.ch == "M2S.BIRsp":
                    d = replace(e, t=e.t + 1, note="注入：重复的 BIRsp")
                    evs.append(d)
                    break
        elif inject == "idreuse":    # 在途 CQID 复用
            for i, e in enumerate(evs):
                if e.ch == "D2H.Req" and e.cqid:
                    evs.insert(i + 1, replace(e, t=e.t + 1, note="注入：在途 CQID 复用"))
                    break
        return sorted(evs, key=lambda e: e.t)


# ---------------------------------------------------------------- 校验器 ----
# @@B:check
def check(evs: List[Ev], hdm: str = "auto", *, complete=True, expected_versions=None) -> List[str]:
    """§8.3 自检清单的可执行版本；返回违规描述（空表示已覆盖规则未报错）。"""
    bad: List[str] = []
    addrs = {e.addr for e in evs if e.addr}

    def has(addr: str, *ops: str) -> bool:
        return any(e.addr == addr and e.op in ops for e in evs)

    # 1) HDM-D 与 HDM-DB 机制混用：同地址既有 MemRdFwd 又有 BISnp
    for a in addrs:
        if has(a, "MemRdFwd") and any(e.ch == "S2M.BISnp" and e.addr == a for e in evs):
            bad.append(f"[规则1] {a}: 同一地址混用 MemRdFwd(HDM-D) 与 BISnp(HDM-DB)")

    # 2) 完成消息必须能对应到请求；显式声明 HDM-H 时不得出现 Cmp-S/E/M
    for e in evs:
        if e.ch == "S2M.NDR" and e.op in ("Cmp-S", "Cmp-E", "Cmp-M"):
            if hdm == "H":
                bad.append(f"[规则2] {e.addr}: HDM-H 区域不应出现 {e.op}")
            elif not any(x.tag == e.tag and x.ch in ("M2S.Req", "M2S.RwD")
                         for x in evs if x is not e):
                bad.append(f"[规则2] {e.addr}: {e.op} 找不到对应请求")

    active = {}

    for i, e in enumerate(evs):
        if e.ch == "Dev.Int":
            continue
        if e.ch in ("H2D.Data", "S2M.DRS") and expected_versions is not None:
            expected = expected_versions.get(e.addr)
            if not e.version or expected is None:
                bad.append(f"[不可判定] #{i} 数据版本证据不足")
            elif e.version != expected:
                bad.append(f"[数据版本] #{i} {e.addr} 期望 {expected} 实际 {e.version}")
        if e.flit == "68B" and (e.ch in ("S2M.BISnp", "M2S.BIRsp") or "Blk" in e.op):
            bad.append(f"[规则4] #{i} 68B 不支持 {e.op}")
        if e.op == "MemSpecRd":
            if e.tag or e.cqid:
                bad.append(f"[规则10] #{i} 推测读不应分配有效 Tag")
            continue

        scope = getattr(e, "scope", "") or "link0"
        if e.ch == "D2H.Req" and e.op not in (
                "RdOwn", "RdCurr", "RdShared", "RdAny", "RdOwnNoData", "CleanEvict", "DirtyEvict"):
            bad.append(f"[未支持] #{i} {e.op}")
            continue
        if e.ch in ("M2S.Req", "M2S.RwD") and e.op not in (
                "MemRdFwd", "MemWrFwd", "MemRd", "MemRdData", "MemInv", "MemWr"):
            bad.append(f"[未支持] #{i} {e.op}")
            continue
        if e.op in ("MemRdFwd", "MemWrFwd"):
            family, ident = "CQ", e.tag
        elif e.ch in ("D2H.Req", "H2D.Data", "H2D.Rsp"):
            family, ident = "CQ", e.cqid
        elif e.ch in ("H2D.Req", "D2H.Rsp", "D2H.Data"):
            family, ident = "UQ", e.uqid
        elif e.ch in ("S2M.BISnp", "M2S.BIRsp"):
            family, ident = "BI", (e.bi, e.bitag) if e.bi and e.bitag else None
        else:
            family, ident = "MEM", e.tag
            scope = (scope, e.ld)
        if not ident:
            bad.append(f"[不可判定] #{i} 缺 {family} 标识")
            continue
        key = (scope, family, ident)
        need = None
        if e.op in ("MemRdFwd", "MemWrFwd"):
            part = "Fwd"
        elif e.ch == "D2H.Req":
            need = {"GO"}
            if e.op in ("RdAny", "RdOwn", "RdShared"):
                need.add("H2D.Data")
            if e.op == "RdCurr":
                need = {"H2D.Data"}
            if e.op == "DirtyEvict":
                need.add("WritePull")
        elif e.ch == "H2D.Req":
            need = {"D2H.Rsp"}
        elif e.ch == "S2M.BISnp":
            need = {"M2S.BIRsp"}
        elif e.ch in ("M2S.Req", "M2S.RwD"):
            need = {"S2M.NDR"}
            if e.op in ("MemRd", "MemRdData"):
                need = {"S2M.DRS"}
                if getattr(e, "need_ndr", False):
                    need.add("S2M.NDR")
        elif e.op == "WritePull":
            part = "WritePull"
        else:
            part = "GO" if e.ch == "H2D.Rsp" and e.op.startswith("GO") else e.ch

        if need is not None:
            if key in active:
                bad.append(f"[规则6/17] #{i} 活动 ID 重用 {key}")
                continue

            active[key] = (i, e, need, set())
            continue
        if key not in active:
            if not complete:
                bad.append(f"[不可判定] #{i} 起始窗口外可能存在请求 {key}")
                continue
            rule = {"BI": 5, "CQ": 3}.get(family, 15)
            bad.append(f"[规则{rule}] #{i} {e.op} 无活动请求 {key}")
            continue
        start, req, need, seen = active[key]
        if e.ch == "S2M.NDR" and req.op == "MemWr" and e.op != "Cmp":
            bad.append(f"[响应] #{i} 本例 MemWr 需要 Cmp")
            continue
        if req.addr and e.addr and req.addr != e.addr:
            bad.append(f"[规则13] #{i} 地址与 #{start} 不符")
            continue
        if part == "Fwd":
            allowed = {"MemRdFwd": {"RdAny", "RdOwnNoData", "RdOwn", "RdCurr", "RdShared"},
                       "MemWrFwd": {"ItoMWr", "WrCur"}}
            if req.op not in allowed[e.op] or seen:
                bad.append(f"[规则3] #{i} {req.op} 与 {e.op} 不兼容")
                continue
            need.clear()
        elif part == "WritePull":
            pull = (scope, "UQ", e.uqid)
            if not e.uqid or pull in active or part not in need:
                bad.append(f"[规则6] #{i} WritePull 关联失败")
                continue
            active[pull] = (i, e, {"D2H.Data"}, set())
        elif part == "D2H.Rsp" and "Fwd" in e.op:
            need.add("D2H.Data")
        elif part == "S2M.NDR" and hdm == "auto" and req.op == "MemRd":
            need.add(part)
        elif part not in need and not (part == "D2H.Data" and "D2H.Rsp" in need):
            bad.append(f"[响应] #{i} {req.op} 不接受 {part}")
            continue
        if part in seen:
            bad.append(f"[规则16] #{i} 重复 {part}")
        seen.add(part)
        if need <= seen:
            del active[key]
    for key, (start, req, need, seen) in active.items():
        state = "规则14" if complete else "不可判定"
        bad.append(f"[{state}] #{start} {req.op} {key} 缺 {sorted(need-seen)}")
    # 9) 多 LD 场景必须带 LD-ID（这里用“存在 LD 字段即为 MLD 场景”近似）
    if any(e.ld is not None for e in evs):
        miss = [e for e in evs if e.ch in ("M2S.Req", "M2S.RwD", "S2M.NDR", "S2M.DRS")
                and e.ld is None and e.flit != "PBR"]
        if miss:
            bad.append(f"[规则9] {len(miss)} 条 mem 消息缺 LD-ID（非 PBR 的 MLD 场景）")
    return bad

# @@E:check


def load(path: str) -> List[Ev]:
    out = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                out.append(Ev(**json.loads(line)))
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="CXL 3.2 trace 生成/校验器")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("list", help="列出内置流程")
    g = sub.add_parser("gen", help="生成一条 trace")
    g.add_argument("flow")
    g.add_argument("--out", default="-")
    g.add_argument("--inject", default="none",
                   choices=["none", "tag", "bisnp", "flit", "orphan", "dup", "idreuse"],
                   help="错误注入；不适用于当前流程时原样输出")
    c = sub.add_parser("check", help="校验 trace 文件")
    c.add_argument("path")
    c.add_argument("--partial", action="store_true", help="截断的采集窗口")
    c.add_argument("--hdm", default="auto", choices=["auto", "H", "D", "DB"],
                   help="显式声明该 trace 所属的 HDM 等级")

    a = ap.parse_args(argv)
    if a.cmd == "list":
        for k, v in Gen.FLOWS.items():
            print(f"{k:14s} {v}")
        return 0
    if a.cmd == "gen":
        evs = Gen().build(a.flow, inject=a.inject)
        lines = [e.as_json() for e in evs]
        text = "\n".join(lines)
        if a.out == "-":
            print(text)
        else:
            with open(a.out, "w", encoding="utf-8") as f:
                f.write(text + "\n")
            print(f"{len(evs)} events -> {a.out}  "
                  f"(端到端 {evs[-1].t:.1f} ns)")
        return 0
    evs = load(a.path)
    if not evs:
        print("INCONCLUSIVE 空采集窗口")
        return 2
    bad = check(evs, hdm=a.hdm, complete=not a.partial)
    if not bad:
        print(f"PASS  {len(evs)} events, span {evs[-1].t:.1f} ns")
        return 0
    status = 2
    for b in bad:
        if b.startswith("[不可判定]"):
            print("INCONCLUSIVE", b)
        elif b.startswith("[未支持]"):
            print("UNSUPPORTED", b)
        else:
            print("FAIL", b)
            status = 1
    return status


if __name__ == "__main__":
    sys.exit(main())
