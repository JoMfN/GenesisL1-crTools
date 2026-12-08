#!/usr/bin/env bash
set -euo pipefail

# genesis_gov_votes_export_v2.sh
#
# Exports proposal outcomes + individual validator vote records for one or more
# GenesisL1 governance proposals.
#
# Outputs (in OUTDIR):
#   proposal_outcomes.csv        one row per proposal that exists on chain
#   proposal_votes.csv           one row per vote message; is_final=true marks the vote that counts
#   proposal_votes.jsonl         same rows as JSON lines
#   validator_participation.csv  one row per validator in the filtered set
#
# Default validator filter:
#   - BONDED validators only
#   - at least 50000 L1 bonded
#
# Usage examples:
#   ./genesis_gov_votes_export_v2.sh 118 119 120
#   ./genesis_gov_votes_export_v2.sh 118-125
#   ./genesis_gov_votes_export_v2.sh 92,94,95,96
#   ./genesis_gov_votes_export_v2.sh 103-106,108-111,116-125,127-128,130-141
#   ./genesis_gov_votes_export_v2.sh --all
#   ./genesis_gov_votes_export_v2.sh --since 103
#   ./genesis_gov_votes_export_v2.sh --include-unbonded --min-stake-l1 0 118-125
#
# Requires:
#   bash >= 4.3, curl, jq, awk, sort, genesisd
#
# Notes:
#   - Votes are reconstructed from vote txs via CometBFT tx_search over the RPC port.
#     The node needs tx_index on AND must have indexed the voting periods asked for
#     (a state-synced node only has txs from its snapshot height onward).
#   - CometBFT caps tx_search per_page at 100 server-side; --per-page is clamped to 1..100.
#     All pages are always fetched, so the page size only changes the number of requests.
#   - The validator and proposal lists are paged through completely (the SDK default page
#     is 100). Paging flag names are read from `genesisd ... --help`, since AutoCLI
#     (SDK v0.50+) uses --page-limit/--page-offset instead of --limit/--offset.
#   - Direct MsgVote / MsgVoteWeighted and authz-wrapped (MsgExec) votes are decoded.
#   - Voter accounts are mapped to validators via `genesisd debug addr <valoper>`.
#     Validators that no longer exist in state cannot be mapped; their votes are not exported.
#   - Proposal IDs that do not exist on chain (e.g. deleted after a failed deposit period)
#     are skipped with a warning and not counted in participation rates.
#   - GenesisL1 uses 18 decimals: 1 L1 = 1e18 base units (el1).

NODE="tcp://127.0.0.1:26657"
RPC="http://127.0.0.1:26657"
OUTDIR="./gov_export"
PER_PAGE=100

# Default validator filter
MIN_STAKE_L1="50000"
INCLUDE_UNBONDED=0

# --all / --since: add every finished proposal with id >= SINCE, as listed by the chain
SINCE=""

readonly TXS_MAX_PER_PAGE=100   # CometBFT RPC hard cap for tx_search per_page
readonly LIST_LIMIT=200         # page size for `query staking validators` / `query gov proposals`
readonly US=$'\x1f'             # internal field separator; not whitespace, so empty fields survive `read`

TMP=""
EARLIEST_BLOCK_TIME=""
POSITIONAL=()
PROPOSAL_IDS=()

usage() {
  cat <<'EOF'
Usage:
  genesis_gov_votes_export_v2.sh [options] PROPOSAL_ID...
  genesis_gov_votes_export_v2.sh [options] --all | --since N [PROPOSAL_ID...]

Proposal IDs: single IDs, ranges and comma lists, freely mixed:
  118 119 120
  118-125
  92,94,95,96
  103-106,108-111,116-125,127-128,130-141
IDs that do not exist on chain are skipped with a warning.

Options:
  --node NODE           genesisd node, default: tcp://127.0.0.1:26657
  --rpc RPC             CometBFT RPC URL for tx_search, default: http://127.0.0.1:26657
  --outdir DIR          output directory, default: ./gov_export
  --per-page N          tx_search page size, 1..100 (CometBFT cap), default: 100
  --min-stake-l1 N      minimum bonded stake in whole L1, default: 50000
  --include-unbonded    include validators that are not BONDED
  --all                 add every proposal whose voting period has ended (PASSED/REJECTED/FAILED)
  --since N             like --all, but only proposals with ID >= N
  -h, --help            show this help

Options also accept the --opt=value form.

Outputs in OUTDIR:
  proposal_outcomes.csv
  proposal_votes.csv
  proposal_votes.jsonl
  validator_participation.csv
EOF
}

die()     { echo "ERROR: $*" >&2; exit 1; }
rpc_die() { echo "ERROR: $*" >&2; exit 2; }
warn()    { echo "WARNING: $*" >&2; }

need_cmd() { command -v "$1" >/dev/null 2>&1 || die "Missing required command: $1"; }
need_val() { [ $# -ge 2 ] && [ -n "$2" ] || die "Option $1 needs a value"; }

# First error line of the last captured stderr, for one-line warnings.
last_err() {
  { grep -m1 -i 'error' "$TMP/err" || head -n1 "$TMP/err"; } 2>/dev/null | tr -d '\r' | cut -c1-200
}

csv_escape() {
  local s="${1:-}"
  s=${s//$'\r'/ }
  s=${s//$'\n'/ }
  s=${s//\"/\"\"}
  printf '"%s"' "$s"
}

# write_csv_row FILE FIELD... : appends one fully quoted CSV row
write_csv_row() {
  local file="$1" out="" f
  shift
  for f in "$@"; do out+="${out:+,}$(csv_escape "$f")"; done
  printf '%s\n' "$out" >> "$file"
}

# Leading-zero strip without extglob ("000123" -> "123", "000" -> "0").
strip_leading_zeros() {
  local s="${1:-0}"
  s="${s#"${s%%[!0]*}"}"
  printf '%s' "${s:-0}"
}

# Compare non-negative integer strings of arbitrary length: true if $1 >= $2.
bigint_ge() {
  local a b
  a="$(strip_leading_zeros "${1%%.*}")"
  b="$(strip_leading_zeros "${2%%.*}")"
  if (( ${#a} != ${#b} )); then
    (( ${#a} > ${#b} ))
    return
  fi
  [[ "$a" == "$b" || "$a" > "$b" ]]
}

min_stake_base() {
  # GenesisL1: 18 decimals, integer-only threshold in whole L1.
  if [ "$MIN_STAKE_L1" = "0" ]; then
    printf '0\n'
  else
    printf '%s000000000000000000\n' "$MIN_STAKE_L1"
  fi
}

# Base units (el1) -> L1 decimal string, exact, no float maths.
#   1 -> 0.000000000000000001   500000000000000000 -> 0.5   1500000000000000000 -> 1.5
format_l1_from_base() {
  local raw int frac
  raw="$(strip_leading_zeros "${1%%.*}")"
  if (( ${#raw} > 18 )); then
    int="${raw:0:${#raw}-18}"
    frac="${raw:${#raw}-18}"
  else
    int="0"
    frac="$(printf '%18s' "$raw")"
    frac="${frac// /0}"
  fi
  frac="${frac%"${frac##*[!0]}"}"   # trim trailing zeros only
  if [ -n "$frac" ]; then
    printf '%s.%s' "$int" "$frac"
  else
    printf '%s' "$int"
  fi
}

# One argument may mix single IDs and ranges: "103-106,108-111,130"
expand_pid_token() {
  local tok="$1" part a b t
  local -a parts=()
  IFS=',' read -r -a parts <<<"$tok"
  for part in ${parts[@]+"${parts[@]}"}; do
    [ -n "$part" ] || continue
    if [[ "$part" =~ ^([0-9]+)-([0-9]+)$ ]]; then
      a=$((10#${BASH_REMATCH[1]}))
      b=$((10#${BASH_REMATCH[2]}))
      if (( a > b )); then t=$a; a=$b; b=$t; fi
      seq "$a" "$b"
    elif [[ "$part" =~ ^[0-9]+$ ]]; then
      echo $((10#$part))
    else
      die "Invalid proposal ID token: '$part' (in '$tok')"
    fi
  done
}

parse_args() {
  while (($#)); do
    case "$1" in
      --*=*)              set -- "${1%%=*}" "${1#*=}" "${@:2}"; continue ;;
      --node)             need_val "$@"; NODE="$2"; shift 2 ;;
      --rpc)              need_val "$@"; RPC="$2"; shift 2 ;;
      --outdir)           need_val "$@"; OUTDIR="$2"; shift 2 ;;
      --per-page)         need_val "$@"; PER_PAGE="$2"; shift 2 ;;
      --min-stake-l1)     need_val "$@"; MIN_STAKE_L1="$2"; shift 2 ;;
      --since)            need_val "$@"; SINCE="$2"; shift 2 ;;
      --all)              SINCE="0"; shift ;;
      --include-unbonded) INCLUDE_UNBONDED=1; shift ;;
      -h|--help)          usage; exit 0 ;;
      --)                 shift; POSITIONAL+=("$@"); break ;;
      -*)                 die "Unknown option: $1 (see --help)" ;;
      *)                  POSITIONAL+=("$1"); shift ;;
    esac
  done

  [[ "$MIN_STAKE_L1" =~ ^[0-9]+$ ]] || die "--min-stake-l1 must be a whole non-negative number of L1"
  [[ "$PER_PAGE" =~ ^[0-9]+$ ]]     || die "--per-page must be a whole number"
  [ -z "$SINCE" ] || [[ "$SINCE" =~ ^[0-9]+$ ]] || die "--since must be a proposal ID"

  MIN_STAKE_L1="$(strip_leading_zeros "$MIN_STAKE_L1")"
  PER_PAGE=$((10#$PER_PAGE))
  [ -z "$SINCE" ] || SINCE=$((10#$SINCE))

  if (( PER_PAGE < 1 || PER_PAGE > TXS_MAX_PER_PAGE )); then
    local clamped=$(( PER_PAGE < 1 ? 1 : TXS_MAX_PER_PAGE ))
    warn "--per-page ${PER_PAGE}: CometBFT tx_search serves at most ${TXS_MAX_PER_PAGE} txs per page; using ${clamped} (all pages are still fetched)"
    PER_PAGE=$clamped
  fi

  if [ ${#POSITIONAL[@]} -eq 0 ] && [ -z "$SINCE" ]; then
    usage >&2
    exit 1
  fi
}

fetch_json() {
  local url="$1"; shift
  curl -fsS -G "$url" "$@"
}

check_rpc() {
  local st idx eh lh
  st="$(fetch_json "$RPC/status")" || rpc_die "Cannot reach CometBFT RPC at ${RPC}/status"
  idx="$(jq -r '(.result // .) | .node_info.other.tx_index // "unknown"' <<<"$st")" \
    || rpc_die "Unexpected /status reply from ${RPC}"
  eh="$(jq -r '(.result // .) | .sync_info.earliest_block_height // "?"' <<<"$st")"
  lh="$(jq -r '(.result // .) | .sync_info.latest_block_height // "?"' <<<"$st")"
  EARLIEST_BLOCK_TIME="$(jq -r '(.result // .) | .sync_info.earliest_block_time // ""' <<<"$st")"
  echo "RPC ${RPC}: tx_index=${idx}, blocks ${eh}..${lh}, earliest block time ${EARLIEST_BLOCK_TIME:-?}" >&2
  [ "$idx" != "off" ] || rpc_die "tx_index is off on ${RPC}: vote txs cannot be searched. Use a node with [tx_index] indexer = \"kv\"."
}

# paged_list OUT KEY ARGS...
# Runs `genesisd ARGS... -o json` page by page and appends every element of .KEY to OUT
# as one JSON line. The pagination flag names are read from the command's --help,
# because they differ between CLI generations:
#   hand-written CLI (SDK <= v0.47):  --limit / --offset
#   AutoCLI          (SDK >= v0.50):  --page-limit / --page-offset
#   very old CLI:                     no paging flags (returns everything at once)
paged_list() {
  local out="$1" key="$2"
  shift 2
  local help lim off page n first prev_first="" offset=0
  help="$(genesisd "$@" --help 2>&1 </dev/null)" || true
  lim="$(grep -oE -- '--(page-)?limit' <<<"$help" | head -n1)" || true
  off="$(grep -oE -- '--(page-)?offset' <<<"$help" | head -n1)" || true
  echo "genesisd $*: paging flags ${lim:-(none)} ${off:-(none)}" >&2

  while :; do
    local -a pg=()
    if [ -n "$lim" ] && [ -n "$off" ]; then
      pg=("$lim" "$LIST_LIMIT" "$off" "$offset")
    elif [ -n "$lim" ]; then
      pg=("$lim" 100000)              # no offset flag: ask for everything in one page
    fi
    if ! page="$(genesisd "$@" --node "$NODE" -o json ${pg[@]+"${pg[@]}"} 2>"$TMP/err" </dev/null)"; then
      (( offset > 0 )) && return 0    # some SDKs error past the last page instead of returning []
      return 1
    fi
    n="$(jq --arg k "$key" '(.[$k] // []) | length' <<<"$page")"
    first="$(jq -c --arg k "$key" '(.[$k] // [])[0]' <<<"$page")"
    if (( offset > 0 )) && [ "$first" = "$prev_first" ]; then
      warn "genesisd $*: ${off} returned the same page twice; stopping"
      return 0
    fi
    jq -c --arg k "$key" '(.[$k] // [])[]' <<<"$page" >> "$out"
    [ -n "$lim" ] && [ -n "$off" ] && (( n >= LIST_LIMIT )) || break
    prev_first="$first"
    offset=$(( offset + LIST_LIMIT ))
  done

  if [ -z "$lim" ] && (( n == 100 )); then
    warn "genesisd $*: exactly 100 results and no paging flag found; the list may be truncated"
  fi
}

# All proposals whose voting period is over (PASSED / REJECTED / FAILED) with id >= $1.
list_finished_proposals() {
  local since="$1" all="$TMP/proposals.jsonl"
  : > "$all"
  if ! paged_list "$all" proposals query gov proposals; then
    # Older SDKs answer "no proposals found" instead of returning an empty list.
    grep -qi 'no proposals found' "$TMP/err" || die "query gov proposals failed: $(last_err)"
  fi
  jq -r --argjson since "$since" '
    select((.status // "" | tostring) | test("PASSED|REJECTED|FAILED"))
    | ((.id // .proposal_id) | tonumber) as $id
    | select($id >= $since)
    | $id' "$all"
}

resolve_proposal_ids() {
  local raw="$TMP/pids.txt" tok before
  : > "$raw"
  for tok in ${POSITIONAL[@]+"${POSITIONAL[@]}"}; do
    expand_pid_token "$tok" >> "$raw"
  done
  if [ -n "$SINCE" ]; then
    before=$(wc -l < "$raw")
    list_finished_proposals "$SINCE" >> "$raw"
    echo "Chain lists $(( $(wc -l < "$raw") - before )) finished proposals with ID >= ${SINCE}" >&2
  fi
  mapfile -t PROPOSAL_IDS < <(sort -n -u "$raw")
  [ ${#PROPOSAL_IDS[@]} -gt 0 ] || die "No proposal IDs to process"
}

extract_proposal_row() {
  local pid="$1" file="$2"
  jq -r --arg pid "$pid" '
    (.proposal // .) as $p
    | ($p.final_tally_result // {}) as $t
    | [ $pid,
        ($p.status // ""),
        ($p.voting_start_time // ""),
        ($p.voting_end_time // ""),
        ($t.yes // $t.yes_count // "0"),
        ($t.abstain // $t.abstain_count // "0"),
        ($t.no // $t.no_count // "0"),
        ($t.no_with_veto // $t.no_with_veto_count // "0") ]
    | map(tostring) | join("\u001f")
  ' "$file"
}

# Prints "hash US height US index" for every indexed tx that voted on proposal $1.
tx_list_for_proposal() {
  local pid="$1" page=1 fetched=0 resp err total n
  while :; do
    resp="$(fetch_json "$RPC/tx_search" \
        --data-urlencode "query=\"proposal_vote.proposal_id='${pid}'\"" \
        --data-urlencode "prove=false" \
        --data-urlencode "page=${page}" \
        --data-urlencode "per_page=${PER_PAGE}")" \
      || rpc_die "tx_search failed for proposal ${pid} at ${RPC}"

    err="$(jq -r '.error.data // .error.message // empty' <<<"$resp")"
    [ -z "$err" ] || rpc_die "RPC tx_search error for proposal ${pid}: ${err}"

    total="$(jq -r '.result.total_count // "0"' <<<"$resp")"
    n="$(jq -r '[.result.txs[]?] | length' <<<"$resp")"
    jq -r '.result.txs[]? | [.hash, (.height | tostring), ((.index // 0) | tostring)] | join("\u001f")' <<<"$resp"

    fetched=$(( fetched + n ))
    (( n > 0 && fetched < total )) || break
    page=$(( page + 1 ))
  done
}

# jq program: one output row per vote message for $pid in a `genesisd query tx` JSON.
# Fields: pid, txhash, height, tx index in block, msg ordinal, voter, option
# Messages are preferred over events: for authz (MsgExec) the event sender is the grantee.
read -r -d '' JQ_VOTES <<'JQ' || true
def TXR: (.tx_response // .);
def MSGS: (TXR.tx.body.messages // TXR.body.messages // []);
def type_of: (.["@type"]? // "" | tostring);
def is_vote: (type_of | test("\\.MsgVote(Weighted)?$"));
def is_exec: (type_of | test("\\.MsgExec$"));
def opt_str:
  if ((.options? // []) | length) > 0
  then [ .options[] | "\(.option):\(.weight)" ] | join("|")
  else (.option // "" | tostring)
  end;
def clean: tostring | gsub("[\t\n\r\u001f]"; " ");
def evs: [ (TXR.logs // [])[]? | .events[]? ] + [ (TXR.events // [])[]? ];
def ev($t; $k): [ evs[] | select(.type == $t) | .attributes[]? | select(.key == $k) | .value | strings | select(. != "") ];
def row($mi; $voter; $opt): [ $pid, $hash, $height, $txi, ($mi | tostring), ($voter | clean), ($opt | clean) ] | join("\u001f");

if ((TXR.code // 0) | tostring) != "0" then empty
else
  [ MSGS | .[]
    | if is_vote then .
      elif is_exec then (.msgs // [])[] | select(is_vote)
      else empty end
    | select((.proposal_id // "" | tostring) == $pid) ] as $votes
  | if ($votes | length) > 0 then
      $votes | to_entries[] | row(.key; (.value.voter // ""); (.value | opt_str))
    else
      row(0;
          ((ev("proposal_vote"; "voter") + ev("message"; "sender")) | first // "");
          (ev("proposal_vote"; "option") | unique | join("|")))
    end
end
JQ

build_validator_map() {
  local out="$1" all="$TMP/validators.jsonl"
  : > "$all"
  paged_list "$all" validators query staking validators \
    || die "query staking validators failed: $(last_err)"

  local min_base n_all n_bonded n_kept=0
  min_base="$(min_stake_base)"
  n_all="$(jq -s 'unique_by(.operator_address) | length' "$all")"
  n_bonded="$(jq -s 'unique_by(.operator_address) | map(select(.status == "BOND_STATUS_BONDED")) | length' "$all")"

  : > "$out"
  local valoper moniker status tokens_base acc
  while IFS="$US" read -r valoper moniker status tokens_base; do
    [ -n "$valoper" ] || continue
    if [ "$INCLUDE_UNBONDED" -ne 1 ] && [ "$status" != "BOND_STATUS_BONDED" ]; then continue; fi
    bigint_ge "$tokens_base" "$min_base" || continue

    acc="$(genesisd debug addr "$valoper" 2>/dev/null </dev/null | awk -F': ' '/Bech32 Acc/ {print $2; exit}')" || true
    if [ -z "$acc" ]; then
      warn "could not derive the account address of ${valoper} (${moniker}); its votes will not be matched"
      continue
    fi
    printf '%s\n' "${acc}${US}${valoper}${US}${moniker}${US}${status}${US}${tokens_base}${US}$(format_l1_from_base "$tokens_base")" >> "$out"
    n_kept=$(( n_kept + 1 ))
  done < <(jq -rs '
      unique_by(.operator_address)[]
      | [ (.operator_address // ""),
          (.description.moniker // "" | gsub("[\t\n\r\u001f]"; " ")),
          (.status // "" | tostring),
          (.tokens // "0" | tostring) ]
      | join("\u001f")' "$all")

  local scope="BONDED only"
  [ "$INCLUDE_UNBONDED" -ne 1 ] || scope="all statuses"
  echo "Validators on chain: ${n_all} (${n_bonded} bonded); kept ${n_kept} [${scope}, min stake ${MIN_STAKE_L1} L1]" >&2
}

write_jsonl_vote() {
  local jsonl_file="$1"
  jq -nc \
    --arg proposal_id "$2" \
    --arg txhash "$3" \
    --arg height "$4" \
    --arg voter "$5" \
    --arg option "$6" \
    --arg validator_moniker "$7" \
    --arg validator_operator "$8" \
    --arg validator_status "$9" \
    --arg bonded_tokens_base "${10}" \
    --arg bonded_tokens_l1 "${11}" \
    --argjson is_final "${12}" \
    '{
      proposal_id: ($proposal_id | tonumber? // $proposal_id),
      txhash: $txhash,
      height: ($height | tonumber? // $height),
      voter: $voter,
      option: $option,
      is_final: $is_final,
      validator_moniker: $validator_moniker,
      validator_operator: $validator_operator,
      validator_status: $validator_status,
      bonded_tokens_base: $bonded_tokens_base,
      bonded_tokens_l1: $bonded_tokens_l1
    }' >> "$jsonl_file"
}

main() {
  parse_args "$@"

  need_cmd curl
  need_cmd jq
  need_cmd genesisd
  need_cmd awk
  need_cmd sort

  TMP="$(mktemp -d)"
  trap 'rm -rf "$TMP"' EXIT

  check_rpc
  resolve_proposal_ids
  echo "Proposals to process (${#PROPOSAL_IDS[@]}): ${PROPOSAL_IDS[*]}" >&2

  mkdir -p "$OUTDIR"
  local outcomes_csv="$OUTDIR/proposal_outcomes.csv"
  local votes_csv="$OUTDIR/proposal_votes.csv"
  local votes_jsonl="$OUTDIR/proposal_votes.jsonl"
  local summary_csv="$OUTDIR/validator_participation.csv"
  local valmap="$TMP/validators_map.tsv"

  echo 'proposal_id,status,voting_start_time,voting_end_time,yes,abstain,no,no_with_veto,indexed_vote_txs' > "$outcomes_csv"
  echo 'proposal_id,txhash,height,voter,validator_moniker,validator_operator,validator_status,bonded_tokens_base,bonded_tokens_l1,option,is_final' > "$votes_csv"
  echo 'validator_moniker,validator_operator,voter_account,validator_status,bonded_tokens_base,bonded_tokens_l1,participated_proposals,total_proposals,participation_rate_pct,total_vote_txs,proposal_ids,changed_votes' > "$summary_csv"
  : > "$votes_jsonl"

  build_validator_map "$valmap"

  declare -A MONIKER_BY_ACC=() VALOPER_BY_ACC=() STATUS_BY_ACC=() TOKENS_BASE_BY_ACC=() TOKENS_L1_BY_ACC=()
  declare -A VOTED_PROPOSALS_BY_ACC=() VOTE_COUNT_BY_ACC=() CHANGED_BY_ACC=()

  local acc valoper moniker status tokens_base tokens_l1
  while IFS="$US" read -r acc valoper moniker status tokens_base tokens_l1; do
    [ -n "$acc" ] || continue
    MONIKER_BY_ACC["$acc"]="$moniker"
    VALOPER_BY_ACC["$acc"]="$valoper"
    STATUS_BY_ACC["$acc"]="$status"
    TOKENS_BASE_BY_ACC["$acc"]="$tokens_base"
    TOKENS_L1_BY_ACC["$acc"]="$tokens_l1"
    VOTED_PROPOSALS_BY_ACC["$acc"]=""
    VOTE_COUNT_BY_ACC["$acc"]=0
    CHANGED_BY_ACC["$acc"]=0
  done < "$valmap"

  local -a counted=() skipped=() not_voting=()
  local total_indexed=0 pid

  for pid in "${PROPOSAL_IDS[@]}"; do
    echo "Processing proposal ${pid}..." >&2

    local pjson="$TMP/proposal_${pid}.json"
    if ! genesisd query gov proposal "$pid" --node "$NODE" -o json >"$pjson" 2>"$TMP/err" </dev/null; then
      warn "proposal ${pid}: $(last_err) -> skipped"
      skipped+=("$pid")
      continue
    fi

    local p_id="" p_status="" vstart="" vend="" yes="" abstain="" no="" nwv=""
    IFS="$US" read -r p_id p_status vstart vend yes abstain no nwv < <(extract_proposal_row "$pid" "$pjson") || true
    if [ -z "$p_status" ]; then
      warn "proposal ${pid}: unreadable proposal JSON -> skipped"
      skipped+=("$pid")
      continue
    fi

    if [ "$p_status" = "PROPOSAL_STATUS_DEPOSIT_PERIOD" ]; then
      write_csv_row "$outcomes_csv" "$p_id" "$p_status" "$vstart" "$vend" "$yes" "$abstain" "$no" "$nwv" "0"
      warn "proposal ${pid}: still in deposit period, no voting yet -> not counted"
      not_voting+=("$pid")
      continue
    fi

    local txraw="$TMP/txs_raw_${pid}" txlist="$TMP/txs_${pid}" rows="$TMP/rows_${pid}" final="$TMP/final_${pid}"
    tx_list_for_proposal "$pid" > "$txraw"
    # chronological (height, index in block), one line per tx hash
    sort -t "$US" -k2,2n -k3,3n "$txraw" | awk -F "$US" '!seen[$1]++' > "$txlist"
    local n_txs
    n_txs=$(wc -l < "$txlist")
    n_txs=$((n_txs))

    write_csv_row "$outcomes_csv" "$p_id" "$p_status" "$vstart" "$vend" "$yes" "$abstain" "$no" "$nwv" "$n_txs"
    counted+=("$pid")
    total_indexed=$(( total_indexed + n_txs ))

    # index-gap checks
    if [ -n "$EARLIEST_BLOCK_TIME" ] && [ -n "$vstart" ] && [[ "${vstart:0:19}" < "${EARLIEST_BLOCK_TIME:0:19}" ]]; then
      warn "proposal ${pid}: voting started ${vstart}, before this node's earliest block (${EARLIEST_BLOCK_TIME}); votes may be missing"
    fi
    if (( n_txs == 0 )); then
      if [[ "${yes}${abstain}${no}${nwv}" =~ [1-9] ]]; then
        warn "proposal ${pid}: tally is non-zero but no vote txs are indexed on ${RPC} (state-synced or pruned index?); its participation reads as 0"
      else
        echo "  No vote txs found for proposal ${pid}." >&2
      fi
      continue
    fi

    : > "$rows"
    local txhash height txi
    while IFS="$US" read -r txhash height txi; do
      [ -n "$txhash" ] || continue
      if ! genesisd query tx "$txhash" --node "$NODE" -o json >"$TMP/tx.json" 2>"$TMP/err" </dev/null; then
        warn "proposal ${pid}: tx ${txhash} could not be queried ($(last_err)) -> skipped"
        continue
      fi
      jq -r --arg pid "$pid" --arg hash "$txhash" --arg height "$height" --arg txi "$txi" \
         "$JQ_VOTES" "$TMP/tx.json" >> "$rows" \
        || warn "proposal ${pid}: tx ${txhash} could not be parsed -> skipped"
    done < "$txlist"

    # Rows are chronological, so the last row per voter is the vote that counts.
    awk -F "$US" -v OFS="$US" '
      NR == FNR { last[$6] = FNR; next }
      { print $0, (last[$6] == FNR ? "true" : "false") }
    ' "$rows" "$rows" > "$final"

    local r_pid r_hash r_height r_txi r_mi voter option is_final
    while IFS="$US" read -r r_pid r_hash r_height r_txi r_mi voter option is_final; do
      # ignore votes from accounts that do not map to the filtered validator set
      [ -n "$voter" ] || continue
      [ -n "${VALOPER_BY_ACC[$voter]:-}" ] || continue

      write_csv_row "$votes_csv" "$r_pid" "$r_hash" "$r_height" "$voter" \
        "${MONIKER_BY_ACC[$voter]}" "${VALOPER_BY_ACC[$voter]}" "${STATUS_BY_ACC[$voter]}" \
        "${TOKENS_BASE_BY_ACC[$voter]}" "${TOKENS_L1_BY_ACC[$voter]}" "$option" "$is_final"

      write_jsonl_vote "$votes_jsonl" "$r_pid" "$r_hash" "$r_height" "$voter" "$option" \
        "${MONIKER_BY_ACC[$voter]}" "${VALOPER_BY_ACC[$voter]}" "${STATUS_BY_ACC[$voter]}" \
        "${TOKENS_BASE_BY_ACC[$voter]}" "${TOKENS_L1_BY_ACC[$voter]}" "$is_final"

      VOTE_COUNT_BY_ACC["$voter"]=$(( ${VOTE_COUNT_BY_ACC[$voter]:-0} + 1 ))
      if [ "$is_final" = "false" ]; then
        CHANGED_BY_ACC["$voter"]=$(( ${CHANGED_BY_ACC[$voter]:-0} + 1 ))
      fi
      case ",${VOTED_PROPOSALS_BY_ACC[$voter]:-}," in
        *,"$r_pid",*) ;;
        *) VOTED_PROPOSALS_BY_ACC["$voter"]="${VOTED_PROPOSALS_BY_ACC[$voter]:+${VOTED_PROPOSALS_BY_ACC[$voter]},}${r_pid}" ;;
      esac
    done < "$final"
  done

  # Denominator: proposals that exist and reached voting (not the IDs typed in).
  local total_proposals=${#counted[@]}
  local proposal_ids participated rate
  while IFS="$US" read -r acc valoper moniker status tokens_base tokens_l1; do
    [ -n "$acc" ] || continue
    proposal_ids="${VOTED_PROPOSALS_BY_ACC[$acc]:-}"
    if [ -n "$proposal_ids" ]; then
      participated="$(awk -F',' '{print NF}' <<<"$proposal_ids")"
    else
      participated=0
    fi
    rate="$(awk -v a="$participated" -v b="$total_proposals" 'BEGIN { if (b == 0) print "0.00"; else printf "%.2f", (a * 100) / b }')"

    write_csv_row "$summary_csv" "$moniker" "$valoper" "$acc" "$status" "$tokens_base" "$tokens_l1" \
      "$participated" "$total_proposals" "$rate" "${VOTE_COUNT_BY_ACC[$acc]:-0}" "$proposal_ids" \
      "${CHANGED_BY_ACC[$acc]:-0}"
  done < "$valmap"

  echo "Done." >&2
  echo "Counted proposals (${total_proposals}): ${counted[*]:-none}" >&2
  [ ${#skipped[@]} -eq 0 ]    || echo "Skipped, not found on chain (${#skipped[@]}): ${skipped[*]}" >&2
  [ ${#not_voting[@]} -eq 0 ] || echo "Skipped, deposit period (${#not_voting[@]}): ${not_voting[*]}" >&2
  echo "Indexed vote txs: ${total_indexed}" >&2
  if (( total_proposals > 0 && total_indexed == 0 )); then
    warn "no vote txs found for ANY of the ${total_proposals} proposals on ${RPC}. The tx index is off, pruned, or starts after these proposals; every participation_rate_pct in ${summary_csv} is meaningless."
  fi
  echo "Wrote:" >&2
  echo "  $outcomes_csv" >&2
  echo "  $votes_csv" >&2
  echo "  $votes_jsonl" >&2
  echo "  $summary_csv" >&2
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
