# Recovering from a failed upgrade

| Interrupted during | State | What to do |
|---|---|---|
| legacy copy | DEST exists, no `legacy.manifest` | run `--to 3 -o DEST` again: verified files are kept, the rest copied |
| import | `--status` shows N of M | `--resume -o DEST` continues after the last committed batch |
| import, power cut mid-batch | the batch's chunks are unreachable | `--resume` redoes the batch; `vault gc` (on DEST) frees the strays |
| verify reports differences | `--activate` refuses | `--cancel` then `--resume` re-imports; check the source with `vault verify` |
| legacy copy damaged later | `--status`: "N file(s) differ from the manifest" | copy again from the VAULT 2 vault, or restore a backup |

The VAULT 2 vault is the fallback in every case: nothing in the upgrade
writes to it. Do not delete it until every key has imported, verified and
activated, and a backup of DEST has been verified.
