# PcapSummary

A first pass over a pcap or pcapng capture: top talkers, DNS queries, HTTP hosts,
TLS server names, and connections to unexpected ports (common backdoor ports, or
an uncommon port on a public address).

```
pip install -e .
python Tools/PcapSummary/pcapsummary.py capture.pcap --top 25
```

Summary rows are `info`. No TCP reassembly is done, so a request or ClientHello
split across packets is missed. Large captures need `--max-bytes` raised.
