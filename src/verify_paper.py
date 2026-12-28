"""Recalculate paper numbers against SSH.log and report every difference.

Run after the pipeline: python -m src.verify_paper
Writes reports/SSH/paper_check.md and exits nonzero when claims differ.
"""
from __future__ import annotations
import argparse, json, re, sys
from pathlib import Path
import numpy as np
import polars as pl
from src.deduplicate import collapse_attempts
from src.detect import (find_brute_force, find_distributed_waves, find_fail_then_accept,
                        find_password_spraying, merge_alert_incidents)
RAW_FAILED = re.compile(r"sshd\[\d+\]: (?:message repeated (\d+) times: \[ )?Failed password for .* from \S+ port")
def count_raw(path):
    lines=guesses=repeated=accepted=0
    with path.open(encoding="utf-8",errors="replace") as fh:
        for line in fh:
            lines+=1; accepted += ": Accepted " in line
            m=RAW_FAILED.search(line)
            if m:
                n=int(m[1] or 1); guesses+=n; repeated+=n if m[1] else 0
    return lines,guesses,repeated,accepted
def collect(raw, processed, reports):
    rows=[]
    def add(place,claim,printed,value,dec=0): rows.append((place,claim,printed,float(value),dec))
    events=pl.read_parquet(processed/"events.parquet"); att=pl.read_parquet(processed/"attempts.parquet")
    failed=att.filter(pl.col("outcome")=="failed"); res=json.loads((reports/"analytics.json").read_text()); grid=pl.read_csv(reports/"rule_grid.csv")
    lines,guesses,repeated,accepted=count_raw(raw); metrics=collapse_attempts(events)[1]; n=failed.height
    for place,claim,p,v in [("Table I","log lines",655147,lines),("Table I","failed guesses",344631,n),("Section III.B","independent raw guess count",344631,guesses),("Table I","source addresses",1008,failed["ip"].n_unique()),("Table I","usernames",1747,failed["user"].n_unique()),("Table I","accepted logins",182,accepted),("Section III.B","guesses from repeated messages",184011,repeated),("Table II","all failure messages",514282,metrics["raw_failed_lines"]),("Table II","Failed password lines",197587,metrics["failed_password_lines"]),("Table II","merge within 5 seconds",194647,metrics["merge_5s_attempts"])]: add(place,claim,p,v)
    for gap in (30,60,300,600): add("Section III.B",f"guesses at {gap}s session gap",344631,collapse_attempts(events,gap)[1]["failed_attempts"])
    d=res["descriptive"]; day=failed.group_by(pl.col("ts").dt.date()).len()["len"]
    for k,p in [("hours",564),("mean",611),("median",50),("std",1060),("p95",2891),("max",5638),("outlier_hours",32),("mean_without_outliers",415),("std_without_outliers",697)]: add("Table IV",k,p,d[k])
    add("Fig. 2","busiest day guesses",77389,day.max())
    ip=failed.group_by("ip").agg(n=pl.len(),sessions=pl.col("pid").n_unique()); counts=np.sort(ip["n"].to_numpy())[::-1]
    add("Fig. 3","top address share (%)",25,counts[0]/n*100); add("Fig. 3","top ten share (%)",75,counts[:10].sum()/n*100); add("Section IV.A","root share (%)",94,(failed["user"]=="root").mean()*100)
    bf=find_brute_force(att,"5m",10); sp=find_password_spraying(att); dist=find_distributed_waves(att); fta=find_fail_then_accept(att)
    for claim,p,v in [("brute force incidents",492,merge_alert_incidents(bf,["ip","user"],"5m").height),("brute force IPs",130,bf["ip"].n_unique()),("spraying alerts",234,sp.height),("spraying IPs",99,sp["ip"].n_unique()),("spray IPs without brute-force alert",63,len(set(sp["ip"])-set(bf["ip"]))),("distributed alerts",14,dist.height),("fail-then-accept alerts",25,fta.height),("max prior failures",5,fta["prior_weighted_tries"].max())]: add("Table V / IV.A",claim,p,v)
    c=res["diagnostic"]["correlation"]; ao=res["diagnostic"]["and_or"]; mc=res["diagnostic"]["burst_test"]
    for claim,p,v,dec in [("log r guesses/addresses",.44,c["pearson_log"][0][1],2),("raw r guesses/addresses",.03,c["pearson"][0][1],2),("log r guesses/logins",.10,c["pearson_log"][0][3],2),("A (%)",29.4,ao["p_a"]*100,1),("B (%)",24.9,ao["p_b"]*100,1),("A and B (%)",18.4,ao["p_and"]*100,1),("independence (%)",7.3,ao["p_and_if_independent"]*100,1),("largest simulated peak",736,mc["largest_simulated_peak"],0)]: add("Section IV.B",claim,p,v,dec)
    six=ip.filter(pl.col("n")==6); add("Section IV.B","exactly-six IPs",370,six.height); add("Section IV.B","six guesses in one PID",359,(six["sessions"]==1).sum())
    ats={t:set(find_brute_force(att,"15m",t)["ip"]) for t in (5,6,7,50)}
    for t,inc,g,a in [(5,48.1,96.7,57.5),(6,44.4,96.5,55.8),(7,23.0,95.5,14.8),(50,4.1,92.9,5.7)]:
        r=grid.filter((pl.col("window")=="15m")&(pl.col("threshold")==t)).row(0,named=True)
        for claim,p,v in [(f"threshold {t} incidents/day",inc,r["incidents_per_day"]),(f"threshold {t} guess coverage (%)",g,r["guess_coverage"]*100),(f"threshold {t} address coverage (%)",a,r["address_coverage"]*100)]: add("Fig. 6",claim,p,v,1)
    add("Section IV.D","lost IPs from threshold 6 to 7",413,len(ats[6]-ats[7])); add("Section IV.D","exactly six among lost",357,len((ats[6]-ats[7])&set(six["ip"])))
    f=res["predictive"]["forecast"]; e=res["predictive"]["early_warning"]
    for claim,p,v,dec in [("mean forecast MSE",6.89,f["test_mse_mean"],2),("last-hour forecast MSE",2.24,f["test_mse_last_hour"],2),("AR MSE",1.73,f["test_mse_ar"],2),("AR order",13,f["best_order"],0),("AR test hours",104,f["n_test"],0),("early warning test addresses",153,e["n_test"],0)]: add("Tables VI-VII",claim,p,v,dec)
    best={r["budget"]:r for r in res["prescriptive"]}
    for budget,mins,t,g,a in [(5,60,35,93.5,6.5),(10,15,14,94.3,10.4),(20,15,8,95.3,14.2),(50,60,5,96.8,57.8)]:
        r=best[budget]; add("Table VIII",f"budget {budget} window minutes",mins,{"1m":1,"5m":5,"15m":15,"30m":30,"1h":60}[r["window"]]); add("Table VIII",f"budget {budget} threshold",t,r["threshold"]); add("Table VIII",f"budget {budget} guess coverage (%)",g,r["guess_coverage"]*100,1); add("Table VIII",f"budget {budget} address coverage (%)",a,r["address_coverage"]*100,1)
    return rows
def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--input",default="data/raw/SSH.log"); ap.add_argument("--processed-dir",default="data/processed/SSH"); ap.add_argument("--reports-dir",default="reports/SSH"); a=ap.parse_args()
    rows=collect(Path(a.input),Path(a.processed_dir),Path(a.reports_dir)); out=["# Check of the numbers in the paper","","| Place | Claim | Paper | Recalculated | Result |","|---|---|---:|---:|---|"]; wrong=0
    for place,claim,p,v,dec in rows:
        ok=abs(v-p)<=.5*10**-dec+1e-9; wrong+=not ok; out.append(f"| {place} | {claim} | {p:,.{dec}f} | {v:,.{dec}f} | {'match' if ok else '**DIFFERENT**'} |")
    out.insert(2,f"{len(rows)-wrong} of {len(rows)} numbers match."); Path(a.reports_dir,"paper_check.md").write_text("\n".join(out)+"\n",encoding="utf-8"); print(f"{len(rows)-wrong} of {len(rows)} paper numbers match.")
    for line in out:
        if "DIFFERENT" in line: print(line)
    return int(bool(wrong))
if __name__=="__main__": sys.exit(main())
