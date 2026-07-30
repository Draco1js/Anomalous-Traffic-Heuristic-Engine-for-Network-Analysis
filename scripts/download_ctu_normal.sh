#!/usr/bin/env bash
set -euo pipefail

destination="${1:-datasets/ctu-normal}"
base_url="https://mcfp.felk.cvut.cz/publicDatasets"

captures=(
  "20|2017-04-30_win-normal.pcap"
  "21|2017-05-02_kali-normal.pcap"
  "22|2017-05-02_kali-normal.pcap"
  "24|2017-04-19_win-normal.pcap"
  "25|2017-04-25_win-normal.pcap"
  "26|2017-04-28_normal.pcap"
  "27|2017_04_30-normal.pcap"
  "28|2017-05-01_normal.pcap"
  "29|2017-05-01_normal.pcap"
  "30|2017-05-01_normal.pcap"
  "31|2017-05-01_normal.pcap"
  "32|2017-05-02_normal.pcap"
)

for entry in "${captures[@]}"; do
  dataset="${entry%%|*}"
  filename="${entry#*|}"
  target_dir="${destination}/${dataset}"
  mkdir -p "${target_dir}"
  curl --fail --location --continue-at - \
    --output "${target_dir}/${filename}" \
    "${base_url}/CTU-Normal-${dataset}/${filename}"
done
