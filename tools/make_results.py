#!/usr/bin/env python3
"""Collects results/*.json into docs/results.js and RESULTS.md."""
import json, base64, pathlib
root = pathlib.Path(__file__).resolve().parent.parent
def load(name): return json.loads((root / "results" / name).read_text())
sets = ["128-w256", "128-w32", "192-w256", "192-w32"]
R = {"base": {s: load(f"base-{s}.json") for s in sets}, "loss": load("loss2-128-w256.json"),
     "allspends": load("allspends-128-w256.json"), "crash": load("crash.json")}
wasm = base64.b64encode((root / "docs" / "dumbvote.wasm").read_bytes()).decode()
(root / "docs" / "results.js").write_text("window.MB_RESULTS = " + json.dumps(R, indent=1) + ";\nwindow.MB_WASM = \"" + wasm + "\";\n")
mbs = lambda r: r["block_bytes_avg"] * 5 / 1e6
out = ["# Results", "", "2,000 validators, 50 slots, one vote per validator per slot, every vote verified. Bytes and hash counts are exact.",
       "Times are from one 2.3 GHz Xeon core with SHA-NI (%.0f to %.0f ns per hash across the four runs)." % (min(r["hash_ns"] for r in R["base"].values()), max(r["hash_ns"] for r in R["base"].values())), "",
       "| Setting | Signature | Vote | Block | MB/s | MB/s x5 | Verify hashes | Block check, 1 core | Sign hashes | Hashes per key |", "|---|---|---|---|---|---|---|---|---|---|"]
for s in sets:
    r = R["base"][s]
    out.append("| %d-bit, w=%d | %d B | %d B | %.0f KB | %.1f | %.1f | %.0f | %.0f ms | %.0f | %.0f |" % (r["security_bits"], r["w"], r["sig_bytes"], r["vote_bytes"],
               r["block_bytes_avg"] / 1000, mbs(r), mbs(r) * 5, r["verify_hashes_per_vote"], r["verify_ms_per_block"], r["sign_hashes_per_vote"], r["keygen_hashes_per_key"]))
a, L, W, C = R["base"]["128-w256"], R["loss"], R["allspends"], R["crash"]
out += ["", "Toly's post: 325 B signature, 400 B vote, 800 KB block, 4 MB/s, 20 MB/s with the x5 multiplier.", "",
        "## Dropped votes", "", "128-bit, w=256, 2%% of votes dropped: %d transactions for %d landed votes (%.1f%% extra, the refills). Lowest unspent-key count seen: %d of a 32-key buffer. Rejected: %d." %
        (L["tx_total"], L["validators"] * L["slots"] - L["lost_votes"], (L["tx_total"] / (L["validators"] * L["slots"] - L["lost_votes"]) - 1) * 100, L["min_unspent_ahead"], L["rejected"]), "",
        "## All four spends, every slot", "", "%.0f transactions and %.2f MB per block, %.1f MB/s before any multiplier, %.0f ms to check on one core." % (W["tx_per_block_avg"], W["block_bytes_avg"] / 1e6, mbs(W), W["verify_ms_per_block"]), "",
        "## Crash test", "", "%d votes per mode, %d crashes each." % (C["votes_per_mode"], C["reserve_first"]["crashes"]), "",
        "| Signer | Keys signed twice | Double-signs that left the machine | Keys burned unused |", "|---|---|---|---|",
        "| Writes key number before signing | %d | %d | %d |" % (C["reserve_first"]["keys_signed_twice"], C["reserve_first"]["double_signs_that_left_the_machine"], C["reserve_first"]["keys_burned_unused"]),
        "| Writes after sending | %d | %d | %d |" % (C["naive"]["keys_signed_twice"], C["naive"]["double_signs_that_left_the_machine"], C["naive"]["keys_burned_unused"]), "",
        "With real signatures (%d pairs): both signatures of a reused key verify in %d of %d pairs. When the first vote had landed, the chain refused the second as spent in %d of %d. When the first never landed, the second was accepted in %d of %d. Restart to a signed vote: %.1f ms." %
        (C["real_signatures"]["trials"], C["real_signatures"]["pairs_where_both_signatures_verify"], C["real_signatures"]["trials"], C["real_signatures"]["second_refused_as_spent"], C["real_signatures"]["first_landed"],
         C["real_signatures"]["second_accepted_when_first_never_landed"], C["real_signatures"]["trials"] - C["real_signatures"]["first_landed"], C["real_signatures"]["restart_to_signed_vote_ms"]), ""]
(root / "RESULTS.md").write_text("\n".join(out))
print("ok")
