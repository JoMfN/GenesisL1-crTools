#!/usr/bin/env bash
set -euo pipefail

# genesis_gov_votes_export_v2.sh
#
# Exports proposal outcomes + individual vote records for one or more proposals.
# Outputs:
#   - proposal_outcomes.csv
#   - proposal_votes.csv
#   - proposal_votes.jsonl
#   - validator_participation.csv
#
# Default filter behavior:
#   - include only BONDED validators
#   - include only validators with at least 50000 L1 staked
#
# Usage examples:
#   ./genesis_gov_votes_export_v2.sh 118 119 120
#   ./genesis_gov_votes_export_v2.sh 118-125
#   ./genesis_gov_votes_export_v2.sh 92,94,95,96
#   ./genesis_gov_votes_export_v2.sh --include-unbonded --min-stake-l1 0 118-125
#
# Requires:
#   bash, curl, jq, genesisd
#
# Notes:
#   - Uses tx_search over the RPC port to reconstruct votes from vote txs.
#   - Maps voter account addresses to validators via `genesisd debug addr`.
#   - GenesisL1 uses 18 decimals, so 1 L1 = 1e18 base units (el1).

NODE="tcp://127.0.0.1:26657"
RPC="http://127.0.0.1:26657"
OUTDIR="./gov_export"
PER_PAGE=100

# Defaults aligned to your request
MIN_STAKE_L1="50000"
INCLUDE_UNBONDED=0

usage() {
  cat <<'EOF'
Usage:
  genesis_gov_votes_export_v2.sh [--node NODE] [--rpc RPC] [--outdir DIR] [--per-page N]
                                 [--min-stake-l1 N] [--include-unbonded]
                                 PROPOSAL_ID...

Proposal IDs may be given as:
  118 119 120
  118-125
  92,94,95,96

Options:
  --node NODE           genesisd node, default: tcp://127.0.0.1:26657
  --rpc RPC             RPC URL for tx_search, default: http://127.0.0.1:26657
  --outdir DIR          output directory, default: ./gov_export
  --per-page N          tx_search page size, default: 100
  --min-stake-l1 N      minimum bonded stake in whole L1 units, default: 50000
  --include-unbonded    include validators that are not BONDED

Outputs in OUTDIR:
  proposal_outcomes.csv
  proposal_votes.csv
  proposal_votes.jsonl
  validator_participation.csv
EOF
}

die() {
  echo "ERROR: $*" >&2
  exit 1
}

rpc_die() {
  echo "ERROR: $*" >&2
  exit 2
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "Missing required command: $1"
}

csv_escape() {
  local s="${1:-}"
  s=${s//$'\r'/ }
  s=${s//$'\n'/ }
  s=${s//\"/\"\"}
  printf '"%s"' "$s"
}

expand_pid_token() {
  local tok="$1"
  if [[ "$tok" =~ ^[0-9]+-[0-9]+$ ]]; then
    local start="${tok%-*}"
    local end="${tok#*-}"
    if (( start > end )); then
      local t="$start"; start="$end"; end="$t"
    fi
    seq "$start" "$end"
  elif [[ "$tok" =~ ^[0-9]+(,[0-9]+)+$ ]]; then
    tr ',' '\n' <<<"$tok"
  elif [[ "$tok" =~ ^[0-9]+$ ]]; then
    printf '%s\n' "$tok"
  else
    die "Invalid proposal ID token: $tok"
  fi
}

parse_args() {
  local positional=()
  while (($#)); do
    case "$1" in
      --node) NODE="${2:-}"; shift 2 ;;
      --rpc) RPC="${2:-}"; shift 2 ;;
      --outdir) OUTDIR="${2:-}"; shift 2 ;;
      --per-page) PER_PAGE="${2:-}"; shift 2 ;;
      --min-stake-l1) MIN_STAKE_L1="${2:-}"; shift 2 ;;
      --include-unbonded) INCLUDE_UNBONDED=1; shift ;;
      -h|--help) usage; exit 0 ;;
      --) shift; positional+=("$@"); break ;;
      -*) die "Unknown option: $1" ;;
      *) positional+=("$1"); shift ;;
    esac
  done

  [[ "$MIN_STAKE_L1" =~ ^[0-9]+$ ]] || die "--min-stake-l1 must be a whole non-negative integer"
  [[ "$PER_PAGE" =~ ^[0-9]+$ ]] || die "--per-page must be a non-negative integer"

  [ ${#positional[@]} -gt 0 ] || { usage; exit 1; }

  PROPOSAL_IDS=()
  for tok in "${positional[@]}"; do
    while IFS= read -r pid; do
      [ -n "$pid" ] && PROPOSAL_IDS+=("$pid")
    done < <(expand_pid_token "$tok")
  done

  mapfile -t PROPOSAL_IDS < <(printf '%s\n' "${PROPOSAL_IDS[@]}" | awk '/^[0-9]+$/' | sort -n -u)
  [ ${#PROPOSAL_IDS[@]} -gt 0 ] || die "No valid proposal IDs found"
}

fetch_json() {
  local url="$1"; shift
  curl -fsS -G "$url" "$@"
}

extract_proposal_row() {
  local pid="$1" file="$2"
  jq -r --arg pid "$pid" '
    def P: .proposal // .;
    def tally: (P.final_tally_result // {});
    [
      $pid,
      (P.status // ""),
      (P.voting_start_time // ""),
      (P.voting_end_time // ""),
      (tally.yes // tally.yes_count // "0"),
      (tally.abstain // tally.abstain_count // "0"),
      (tally.no // tally.no_count // "0"),
      (tally.no_with_veto // tally.no_with_veto_count // "0")
    ] | @tsv
  ' "$file"
}

# Compare non-negative integer strings of arbitrary length.
bigint_ge() {
  local a="${1:-0}"
  local b="${2:-0}"
  a="${a##+(0)}"; b="${b##+(0)}"
  [ -n "$a" ] || a="0"
  [ -n "$b" ] || b="0"
  if [ ${#a} -gt ${#b} ]; then
    return 0
  elif [ ${#a} -lt ${#b} ]; then
    return 1
  else
    [[ "$a" == "$b" || "$a" > "$b" ]]
  fi
}

min_stake_base() {
  # GenesisL1: 18 decimals, integer-only threshold in whole L1.
  if [ "$MIN_STAKE_L1" = "0" ]; then
    printf '0\n'
  else
    printf '%s000000000000000000\n' "$MIN_STAKE_L1"
  fi
}

format_l1_from_base() {
  local raw="${1:-0}"
  raw="${raw%%.*}"
  raw="${raw##+(0)}"
  [ -n "$raw" ] || raw="0"

  if [ ${#raw} -le 18 ]; then
    local frac
    frac=$(printf "%018d" "$raw")
    frac="${frac%%0*}${frac#${frac%%[!0]*}}"
    frac="${frac%${frac##*[!0]}}"
    if [ -z "$frac" ]; then
      printf '0'
    else
      # trim trailing zeroes
      frac="${frac%0}"
      while [[ "$frac" == *0 ]]; do frac="${frac%0}"; done
      printf '0.%s' "$frac"
    fi
  else
    local intpart="${raw:0:${#raw}-18}"
    local frac="${raw:${#raw}-18}"
    while [[ "$frac" == *0 ]]; do frac="${frac%0}"; done
    if [ -n "$frac" ]; then
      printf '%s.%s' "$intpart" "$frac"
    else
      printf '%s' "$intpart"
    fi
  fi
}

tx_hashes_for_proposal() {
  local pid="$1"
  local page=1
  local fetched=0

  while :; do
    local resp
    if ! resp="$(
      fetch_json "$RPC/tx_search" \
        --data-urlencode "query=\"proposal_vote.proposal_id='${pid}'\"" \
        --data-urlencode "prove=false" \
        --data-urlencode "page=${page}" \
        --data-urlencode "per_page=${PER_PAGE}"
    )"; then
      rpc_die "tx_search failed for proposal ${pid} at ${RPC}"
    fi

    local rpc_error
    rpc_error="$(jq -r '.error.data // .error.message // empty' <<<"$resp")"
    if [ -n "$rpc_error" ]; then
      rpc_die "RPC tx_search error for proposal ${pid}: ${rpc_error}"
    fi

    local total_count hashes_count
    total_count="$(jq -r '.result.total_count // "0"' <<<"$resp")"
    hashes_count="$(jq -r '[.result.txs[]?.hash] | length' <<<"$resp")"

    jq -r '.result.txs[]?.hash' <<<"$resp"

    fetched=$(( fetched + hashes_count ))
    if [ "$hashes_count" -eq 0 ] || [ "$fetched" -ge "$total_count" ]; then
      break
    fi
    page=$(( page + 1 ))
  done
}

write_jsonl_vote() {
  local jsonl_file="$1"
  local pid="$2"
  local txhash="$3"
  local height="$4"
  local voter="$5"
  local option="$6"
  local moniker="$7"
  local valoper="$8"
  local status="$9"
  local tokens_base="${10}"
  local tokens_l1="${11}"

  jq -nc \
    --arg proposal_id "$pid" \
    --arg txhash "$txhash" \
    --arg height "$height" \
    --arg voter "$voter" \
    --arg option "$option" \
    --arg validator_moniker "$moniker" \
    --arg validator_operator "$valoper" \
    --arg validator_status "$status" \
    --arg bonded_tokens_base "$tokens_base" \
    --arg bonded_tokens_l1 "$tokens_l1" \
    '{
      proposal_id: ($proposal_id | tonumber? // $proposal_id),
      txhash: $txhash,
      height: ($height | tonumber? // $height),
      voter: $voter,
      option: $option,
      validator_moniker: $validator_moniker,
      validator_operator: $validator_operator,
      validator_status: $validator_status,
      bonded_tokens_base: $bonded_tokens_base,
      bonded_tokens_l1: $bonded_tokens_l1
    }' >> "$jsonl_file"
}

build_validator_map() {
  local mapfile="$1"
  : > "$mapfile"

  local min_base
  min_base="$(min_stake_base)"

  local vals_json
  vals_json="$(mktemp)"
  genesisd query staking validators --node "$NODE" -o json > "$vals_json"

  jq -r '
    (.validators // [])[]
    | [
        (.operator_address // ""),
        (.description.moniker // ""),
        (.status // ""),
        (.tokens // "0")
      ] | @tsv
  ' "$vals_json" |
  while IFS=$'\t' read -r valoper moniker status tokens_base; do
    [ -n "$valoper" ] || continue

    local include=1
    if [ "$INCLUDE_UNBONDED" -ne 1 ] && [ "$status" != "BOND_STATUS_BONDED" ]; then
      include=0
    fi
    if ! bigint_ge "$tokens_base" "$min_base"; then
      include=0
    fi

    [ "$include" -eq 1 ] || continue

    local dbg acc cons tokens_l1
    dbg="$(genesisd debug addr "$valoper" 2>/dev/null || true)"
    acc="$(awk -F': ' '/Bech32 Acc/ {print $2}' <<<"$dbg" | head -n1)"
    cons="$(awk -F': ' '/Bech32 Cons/ {print $2}' <<<"$dbg" | head -n1)"
    tokens_l1="$(format_l1_from_base "$tokens_base")"

    printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
      "$acc" "$valoper" "$moniker" "$status" "$tokens_base" "$tokens_l1" >> "$mapfile"
  done

  rm -f "$vals_json"
}

main() {
  need_cmd bash
  need_cmd curl
  need_cmd jq
  need_cmd genesisd

  parse_args "$@"

  mkdir -p "$OUTDIR"
  local TMP
  TMP="$(mktemp -d)"

  local outcomes_csv votes_csv votes_jsonl summary_csv valmap_tsv
  outcomes_csv="$OUTDIR/proposal_outcomes.csv"
  votes_csv="$OUTDIR/proposal_votes.csv"
  votes_jsonl="$OUTDIR/proposal_votes.jsonl"
  summary_csv="$OUTDIR/validator_participation.csv"
  valmap_tsv="$TMP/validators_map.tsv"

  echo 'proposal_id,status,voting_start_time,voting_end_time,yes,abstain,no,no_with_veto' > "$outcomes_csv"
  echo 'proposal_id,txhash,height,voter,validator_moniker,validator_operator,validator_status,bonded_tokens_base,bonded_tokens_l1,option' > "$votes_csv"
  echo 'validator_moniker,validator_operator,voter_account,validator_status,bonded_tokens_base,bonded_tokens_l1,participated_proposals,total_proposals,participation_rate_pct,total_vote_txs,proposal_ids' > "$summary_csv"
  : > "$votes_jsonl"

  build_validator_map "$valmap_tsv"

  declare -A MONIKER_BY_ACC
  declare -A VALOPER_BY_ACC
  declare -A STATUS_BY_ACC
  declare -A TOKENS_BASE_BY_ACC
  declare -A TOKENS_L1_BY_ACC
  declare -A VOTED_PROPOSALS_BY_ACC
  declare -A VOTE_COUNT_BY_ACC

  while IFS=$'\t' read -r acc valoper moniker status tokens_base tokens_l1; do
    [ -n "$acc" ] || continue
    MONIKER_BY_ACC["$acc"]="$moniker"
    VALOPER_BY_ACC["$acc"]="$valoper"
    STATUS_BY_ACC["$acc"]="$status"
    TOKENS_BASE_BY_ACC["$acc"]="$tokens_base"
    TOKENS_L1_BY_ACC["$acc"]="$tokens_l1"
    VOTED_PROPOSALS_BY_ACC["$acc"]=""
    VOTE_COUNT_BY_ACC["$acc"]=0
  done < "$valmap_tsv"

  for pid in "${PROPOSAL_IDS[@]}"; do
    echo "Processing proposal ${pid}..." >&2

    local proposal_json
    proposal_json="$TMP/proposal_${pid}.json"
    genesisd query gov proposal "$pid" --node "$NODE" -o json > "$proposal_json"

    extract_proposal_row "$pid" "$proposal_json" | while IFS=$'\t' read -r c1 c2 c3 c4 c5 c6 c7 c8; do
      printf '%s,%s,%s,%s,%s,%s,%s,%s\n' \
        "$(csv_escape "$c1")" "$(csv_escape "$c2")" "$(csv_escape "$c3")" "$(csv_escape "$c4")" \
        "$(csv_escape "$c5")" "$(csv_escape "$c6")" "$(csv_escape "$c7")" "$(csv_escape "$c8")" \
        >> "$outcomes_csv"
    done

    local hashes_file
    hashes_file="$TMP/hashes_${pid}.txt"
    tx_hashes_for_proposal "$pid" | sort -u > "$hashes_file"

    if [ ! -s "$hashes_file" ]; then
      echo "  No vote txs found for proposal ${pid}." >&2
      continue
    fi

    while IFS= read -r txhash; do
      [ -n "$txhash" ] || continue

      local tx_json
      tx_json="$TMP/tx_${txhash}.json"
      genesisd query tx "$txhash" --node "$NODE" -o json > "$tx_json"

      local parsed
      parsed="$(jq -r --arg txhash_in "$txhash" --arg pid "$pid" '
        def TXR: .tx_response // .;
        def LOGS: (TXR.logs // .logs // []);
        def MSGS: (.tx.body.messages // .body.messages // []);
        def event_vals($etype; $akey):
          [ LOGS[]?.events[]?
            | select(.type == $etype)
            | .attributes[]?
            | select(.key == $akey)
            | .value
          ];
        def first_nonempty($arr):
          ($arr | map(select(. != null and . != "")) | first // "");
        def join_nonempty($arr):
          ($arr | map(select(. != null and . != "")) | unique | join("|"));

        [
          (TXR.txhash // .txhash // $txhash_in),
          (TXR.height // .height // ""),
          $pid,
          (
            first_nonempty(
              event_vals("message"; "sender")
              + [ MSGS[]? | .voter? ]
              + [ MSGS[]? | .sender? ]
            )
          ),
          (
            (
              join_nonempty(event_vals("proposal_vote"; "option"))
            ) as $evopt
            | if $evopt != "" then $evopt
              else
                join_nonempty(
                  [ MSGS[]?
                    | if has("option") then (.option | tostring)
                      elif has("options") then ([ .options[]? | ((.option | tostring) + ":" + (.weight | tostring)) ] | join("|"))
                      else empty
                      end
                  ]
                )
              end
          )
        ] | @tsv
      ' "$tx_json")"

      local out_txhash out_height out_pid voter option
      IFS=$'\t' read -r out_txhash out_height out_pid voter option <<<"$parsed"

      # ignore votes from accounts that do not map to the filtered validator set
      [ -n "$voter" ] || continue
      [ -n "${VALOPER_BY_ACC[$voter]:-}" ] || continue

      local moniker="${MONIKER_BY_ACC[$voter]:-}"
      local valoper="${VALOPER_BY_ACC[$voter]:-}"
      local status="${STATUS_BY_ACC[$voter]:-}"
      local tokens_base="${TOKENS_BASE_BY_ACC[$voter]:-}"
      local tokens_l1="${TOKENS_L1_BY_ACC[$voter]:-}"

      printf '%s,%s,%s,%s,%s,%s,%s,%s,%s,%s\n' \
        "$(csv_escape "$out_pid")" \
        "$(csv_escape "$out_txhash")" \
        "$(csv_escape "$out_height")" \
        "$(csv_escape "$voter")" \
        "$(csv_escape "$moniker")" \
        "$(csv_escape "$valoper")" \
        "$(csv_escape "$status")" \
        "$(csv_escape "$tokens_base")" \
        "$(csv_escape "$tokens_l1")" \
        "$(csv_escape "$option")" \
        >> "$votes_csv"

      write_jsonl_vote "$votes_jsonl" "$out_pid" "$out_txhash" "$out_height" "$voter" "$option" \
        "$moniker" "$valoper" "$status" "$tokens_base" "$tokens_l1"

      VOTE_COUNT_BY_ACC["$voter"]=$(( ${VOTE_COUNT_BY_ACC["$voter"]:-0} + 1 ))
      case ",${VOTED_PROPOSALS_BY_ACC[$voter]:-}," in
        *,"$out_pid",*) ;;
        *)
          if [ -n "${VOTED_PROPOSALS_BY_ACC[$voter]:-}" ]; then
            VOTED_PROPOSALS_BY_ACC["$voter"]="${VOTED_PROPOSALS_BY_ACC[$voter]},$out_pid"
          else
            VOTED_PROPOSALS_BY_ACC["$voter"]="$out_pid"
          fi
          ;;
      esac
    done < "$hashes_file"
  done

  local total_proposals
  total_proposals="${#PROPOSAL_IDS[@]}"

  while IFS=$'\t' read -r acc valoper moniker status tokens_base tokens_l1; do
    [ -n "$acc" ] || continue
    local proposal_ids participated rate votes
    proposal_ids="${VOTED_PROPOSALS_BY_ACC[$acc]:-}"
    if [ -n "$proposal_ids" ]; then
      participated="$(awk -F',' '{print NF}' <<<"$proposal_ids")"
    else
      participated=0
    fi
    votes="${VOTE_COUNT_BY_ACC[$acc]:-0}"
    rate="$(awk -v a="$participated" -v b="$total_proposals" 'BEGIN { if (b==0) print "0.00"; else printf "%.2f", (a*100)/b }')"

    printf '%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s\n' \
      "$(csv_escape "$moniker")" \
      "$(csv_escape "$valoper")" \
      "$(csv_escape "$acc")" \
      "$(csv_escape "$status")" \
      "$(csv_escape "$tokens_base")" \
      "$(csv_escape "$tokens_l1")" \
      "$(csv_escape "$participated")" \
      "$(csv_escape "$total_proposals")" \
      "$(csv_escape "$rate")" \
      "$(csv_escape "$votes")" \
      "$(csv_escape "$proposal_ids")" \
      >> "$summary_csv"
  done < "$valmap_tsv"

  echo "Done." >&2
  echo "Applied validator filter:" >&2
  if [ "$INCLUDE_UNBONDED" -eq 1 ]; then
    echo "  status: all" >&2
  else
    echo "  status: BONDED only" >&2
  fi
  echo "  min stake: ${MIN_STAKE_L1} L1" >&2
  echo "Wrote:" >&2
  echo "  $outcomes_csv" >&2
  echo "  $votes_csv" >&2
  echo "  $votes_jsonl" >&2
  echo "  $summary_csv" >&2
}

main "$@"
