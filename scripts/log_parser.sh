#!/bin/bash
set -u

check_dependencies() {
    local cmd

    for cmd in mktemp rm date sort uniq wc tr dirname mv awk grep; do
        if ! command -v "$cmd" >/dev/null 2>&1; then
            printf 'Error: Required dependency missing: %s\n' "$cmd" >&2
            exit 1
        fi
    done
}

EXPORT_FORMAT=""
EXPORT_OUTPUT=""
LOG_FILES=()

format_seen=0
output_seen=0

usage() {
    printf 'Usage: %s <file> [--format json|csv --output <path>]\n' "$0"
    printf '       %s --help\n' "$0"
}

while (( $# > 0 )); do
    case "$1" in
        --format)
            if (( format_seen )); then
                echo "Error: Duplicate --format option." >&2
                exit 2
            fi

            if (( $# < 2 )) || [[ -z "$2" || "$2" == -* ]]; then
                echo "Error: --format requires an argument." >&2
                exit 2
            fi

            EXPORT_FORMAT="$2"
            format_seen=1
            shift 2
            ;;

        --output)
            if (( output_seen )); then
                echo "Error: Duplicate --output option." >&2
                exit 2
            fi

            if (( $# < 2 )) || [[ -z "$2" || "$2" == -* ]]; then
                echo "Error: --output requires an argument." >&2
                exit 2
            fi

            EXPORT_OUTPUT="$2"
            output_seen=1
            shift 2
            ;;

        -h|--help)
            usage
            exit 0
            ;;

        --)
            shift
            LOG_FILES+=("$@")
            break
            ;;

        -*)
            echo "Error: Unknown option '$1'." >&2
            exit 2
            ;;

        *)
            LOG_FILES+=("$1")
            shift
            ;;
    esac
done

if (( ${#LOG_FILES[@]} != 1 )); then
    echo "Usage: $0 <file> [--format json|csv --output <path>]" >&2
    exit 2
fi

in_file="${LOG_FILES[0]}"

if [[ ! -e "$in_file" ]]; then
    echo "Error: '$in_file' doesn't exist." >&2
    exit 1
elif [[ -L "$in_file" || ! -f "$in_file" ]]; then
    echo "Error: '$in_file' is not a regular file." >&2
    exit 1
elif [[ ! -s "$in_file" ]]; then
    echo "Error: '$in_file' is empty." >&2
    exit 1
elif [[ ! -r "$in_file" ]]; then
    echo "Error: $in_file is not readable (Permission denied)." >&2
    exit 1
fi


validate_export_args() {
    if [[ -n "$EXPORT_OUTPUT" && -z "$EXPORT_FORMAT" ]]; then
        echo "Error: --output requires --format json|csv." >&2
        exit 2
    fi

    if [[ -n "$EXPORT_FORMAT" ]]; then
        EXPORT_FORMAT="$(printf '%s' "$EXPORT_FORMAT" | tr '[:upper:]' '[:lower:]')"
        case "$EXPORT_FORMAT" in
            json|csv) ;;
            *)
                echo "Error: Invalid export format '$EXPORT_FORMAT' (expected: json or csv)." >&2
                exit 2
                ;;
        esac

        if [[ -z "$EXPORT_OUTPUT" ]]; then
            echo "Error: --output <path> is required when --format is specified." >&2
            exit 2
        fi

        local out_dir
        out_dir="$(dirname "$EXPORT_OUTPUT")"
        if [[ ! -d "$out_dir" || ! -w "$out_dir" ]]; then
            echo "Error: Output directory does not exist or is not writable: $out_dir" >&2
            exit 1
        fi
        if [[ -e "$EXPORT_OUTPUT" && ! -w "$EXPORT_OUTPUT" ]]; then
            echo "Error: Output file is not writable: $EXPORT_OUTPUT" >&2
            exit 1
        fi
    fi
}
check_dependencies
validate_export_args

TMP_DIR="$(mktemp -d)" || {
    echo "Error: Failed to create temporary directory." >&2
    exit 1
}

trap 'rm -rf -- "$TMP_DIR"' EXIT

SSH_SEQ_TSV="$TMP_DIR/ssh_sequences.tsv"

: > "$SSH_SEQ_TSV" || {
    echo "Error: Failed to initialize temporary file." >&2
    exit 1
}

json_escape() {
    local s="$1"
    local i char escaped

    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"

    for ((i=1; i<32; i++)); do
        printf -v char '%b' "\\$(printf '%03o' "$i")"
        printf -v escaped '\\u%04x' "$i"
        s="${s//"$char"/"$escaped"}"
    done

    printf '%s' "$s"
}

csv_escape() {
    local s="$1"

    case "$s" in
        '='*|'+'*|'-'*|'@'*|$'\t'*|$'\r'*|$'\n'*)
            s="'$s"
            ;;
    esac

    s="${s//\"/\"\"}"
    printf '"%s"' "$s"
}


correlate_ssh_bursts() {
    local log_file="$1"
    local threshold="${2:-5}"
    local window="${3:-300}"
    local burst_pattern='^([A-Z][a-z]{2} +[0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2}) [^ ]+ sshd\[[0-9]+\]: (Failed|Accepted) (password|publickey) for (invalid user )?([^ ]+) from ([0-9a-fA-F:.]+) port'

    local year="${LOG_YEAR:-$(date +%Y)}"
    local timezone="${LOG_TZ:-UTC}"
    local events_file="$TMP_DIR/events.tsv"
    local sorted_file="$TMP_DIR/events_sorted.tsv"
    local previous_month="" current_month="" ts status user ip
    # Extract once, then convert timestamps in one AWK process.
    while IFS= read -r line || [[ -n "$line" ]]; do
        if [[ "$line" =~ $burst_pattern ]]; then
            printf '%s\t%s\t%s\t%s\n' "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[5]}" "${BASH_REMATCH[6]}"
        fi
    done < <(LC_ALL=C grep -E -- "$burst_pattern" "$log_file") | LC_ALL=C TZ="$timezone" awk -F '\t' -v year="$year" '
        BEGIN { OFS="\t"; split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", m, " "); for(i=1;i<=12;i++) month[m[i]]=i }
        {
            split($1,t,/[ :]+/); if (!(t[1] in month)) next
            if (prev=="Dec" && t[1]=="Jan") year++
            spec=sprintf("%04d %02d %02d %02d %02d %02d",year,month[t[1]],t[2],t[3],t[4],t[5])
            epoch=mktime(spec " -1")
            if (epoch==-1 || strftime("%Y %m %d %H %M %S",epoch)!=spec) next
            prev=t[1]; print $3,$4,epoch,$2,$1
        }' > "$events_file" || return 1
    LC_ALL=C sort -s -t $'\t' -k1,1 -k2,2 -k3,3n "$events_file" > "$sorted_file" || return 1
    # Each failure enters and leaves the active window at most once.
    awk -F '\t' -v threshold="$threshold" -v window="$window" '
        BEGIN { OFS="\t"; head=1; tail=0 }
        {
            if ($1!=user || $2!=ip) {
                for (i in times) delete times[i]; for (i in labels) delete labels[i]
                head=1; tail=0; user=$1; ip=$2
            }
            while (head<=tail && times[head] < $3-window) { delete times[head]; delete labels[head]; head++ }
            if ($4=="Failed") { times[++tail]=$3; labels[tail]=$5 }
            else if (tail-head+1>=threshold) print ip,user,tail-head+1,$3-times[head],labels[head],$5
        }' "$sorted_file" > "$SSH_SEQ_TSV" || return 1
    local -a summary_rows=() detail_blocks=()
    local count duration first_fail_ts ev_ts
    while IFS=$'\t' read -r ip user count duration first_fail_ts ev_ts; do
        summary_rows+=("$(printf '%-18s %-12s %-11d %ds' "$ip" "$user" "$count" "$duration")")
        detail_blocks+=("$(printf 'Source IP:        %s\nUsername:         %s\nFailed Attempts:  %d\nFirst Failure:    %s\nSuccessful Login: %s\nDuration:         %d seconds' "$ip" "$user" "$count" "$first_fail_ts" "$ev_ts" "$duration")")
    done < "$SSH_SEQ_TSV"

    printf '=== Suspicious SSH Authentication Sequences ===\n\n'
    printf 'Detection Criteria:\n'
    printf 'Minimum Failed Attempts: %d\n' "$threshold"
    printf 'Time Window: %d seconds\n' "$window"
    printf 'Correlation: Same username and source IP\n\n'
    printf 'Total Suspicious Sequences: %d\n\n' "${#summary_rows[@]}"

    if (( ${#summary_rows[@]} > 0 )); then
        printf '%-18s %-12s %-11s %s\n' "Source IP" "Username" "Failures" "Duration"
        for row in "${summary_rows[@]}"; do
            printf '%s\n' "$row"
        done

        printf '\n--- Sequence Details ---\n\n'
        for block in "${detail_blocks[@]}"; do
            printf '%s\n\n' "$block"
        done
    fi
}

if [[ -n "$EXPORT_OUTPUT" ]]; then
    exec 3>&1
    exec 1>/dev/null
fi


ssh_pattern='^[A-Z][a-z]{2} [ 0-9][0-9] [0-9]{2}:[0-9]{2}:[0-9]{2} [^ ]+ sshd\[[0-9]+\]: (Accepted|Failed|Invalid user|Disconnected from authenticating user|Connection closed)'
web_pattern='^[0-9a-fA-F:.]+ [^ ]+ [^ ]+ \[[0-9]{2}/[A-Z][a-z]{2}/[0-9]{4}:[0-9]{2}:[0-9]{2}:[0-9]{2} [+-][0-9]{4}\] "(GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH) [^"]+ HTTP/[0-9.]+" [0-9]{3} ([0-9]+|-)'
ssh_counter=$(LC_ALL=C grep -Ec -- "$ssh_pattern" "$in_file")
web_counter=$(LC_ALL=C grep -Ec -- "$web_pattern" "$in_file")

min_threshold=1
if (( $web_counter >=$min_threshold && $ssh_counter >=$min_threshold )); then
    echo "Error: Mixed log formats are not supported." >&2
    exit 1
elif (( $ssh_counter >=$min_threshold )); then
	category="ssh"
	echo "Detected format: SSH Authentication Log"
elif (( $web_counter >=$min_threshold )); then
	category="web"
	echo "Detected format: Web Access Log"
else
	echo "Error: Unsupported or unrecognized log format." >&2
	exit 1
fi

failed_pattern='sshd\[[0-9]+\]: Failed password for (invalid user )?([^ ]+) from ([0-9a-fA-F:.]+) port'
total_failed=0
user=()
ip=()

declare -A ip_count=()
declare -a web_ips=()
declare -a urls=()
declare -a url_request=()

event_counter=0
web_total_requests=0
web_unique_ips=0
if [[ "$category" == "ssh" ]]; then
	while IFS= read -r line || [[ -n "$line" ]]; do
        if [[ "$line" =~ $failed_pattern ]]; then
		user+=("${BASH_REMATCH[2]}")
		ip+=("${BASH_REMATCH[3]}")
		((++total_failed))
        fi
done < <(LC_ALL=C grep -E -- "$failed_pattern" "$in_file")
declare -A ip_count

for addr in "${ip[@]}"; do
	((++ip_count["$addr"]))
done
printf "\n"
echo "=== SSH Failed Login Analysis ==="
echo "Total Failed Logins: ${total_failed}"
printf "\n"
if [[ "${LOG_VERBOSE:-1}" != 0 && -z "$EXPORT_FORMAT" ]]; then
    printf "%-18s %s\n" "Source IP" "Username"
    for ((i=0;i<${#user[@]};i++)); do
        printf "%-18s %s\n" "${ip[$i]}" "${user[$i]}"
    done
fi


echo "=== Failed SSH Attempts by IP ==="
printf "\n"
printf "%-18s %s\n" "Source IP" "Failures"
for u_ip in "${!ip_count[@]}"; do
        printf "%-18s %s\n" "$u_ip" "${ip_count[$u_ip]}"
done | sort -k2 -nr
correlate_ssh_bursts "$in_file" || exit 1

declare -i event_counter=0
declare -a web_ips=()
declare -a urls=()
declare -a url_request=()
	elif [[ "$category" == "web" ]]; then
    web_event_re='^([0-9a-fA-F:.]+) [^ ]+ [^ ]+ \[[0-9]{2}/[A-Z][a-z]{2}/[0-9]{4}:[0-9]{2}:[0-9]{2}:[0-9]{2} [+-][0-9]{4}\] "(GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH) ([^"]+) HTTP/[0-9.]+" [0-9]{3} ([0-9]+|-)'

    while IFS= read -r line || [[ -n "$line" ]]; do
        if [[ "$line" =~ $web_event_re ]]; then
            web_ips+=("${BASH_REMATCH[1]}")
            urls+=("${BASH_REMATCH[3]}")
        fi
    done < "$in_file"

    web_total_requests=${#web_ips[@]}
    web_unique_ips=$(printf '%s\n' "${web_ips[@]}" | sort -u | wc -l)

    mapfile -t url_request < <(
        printf '%s\n' "${urls[@]}" | sort | uniq -c | sort -rn -k1,1
    )

    printf '\n=== Web Access Log Analysis ===\n\n'
    echo "Total Requests: $web_total_requests"
    echo "Unique Client IPs: $web_unique_ips"

    printf '\n=== Most Requested URLs ===\n\n'
    printf '%-18s %s\n' "URL" "Requests"

    for row in "${url_request[@]}"; do
        read -r count url <<< "$row"
        printf '%-18s %d\n' "$url" "$count"
    done
fi

write_export() (
    set -e
    set -o pipefail

    local out="$1"
    local tmp_out
    local first k i
    local s_ip s_user s_cnt s_dur s_first s_succ
    local row count url
    local generated_at

    # Validate export format
    case "$EXPORT_FORMAT" in
        json|csv) ;;
        *)
            echo "Error: Unsupported export format." >&2
            exit 1
            ;;
    esac

    # Protect the original log file
    if [[ "$in_file" -ef "$out" ]]; then
        echo "Error: Output cannot overwrite the input log." >&2
        exit 1
    fi

    # Reject unsafe output destinations
    if [[ -L "$out" || ( -e "$out" && ! -f "$out" ) ]]; then
        echo "Error: Output must be a regular file." >&2
        exit 1
    fi

    # Create a temporary output file in the destination directory
    tmp_out="$(mktemp -- "${out}.tmp.XXXXXXXX")"

    trap 'rm -f -- "$tmp_out"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    generated_at="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

        if [[ "$EXPORT_FORMAT" == "json" ]]; then
        {
            printf '{\n'
            printf '  "format": "%s",\n' "$category"

            if [[ "$category" == "ssh" ]]; then
                printf '  "total_failed_logins": %d,\n' "$total_failed"
                printf '  "failures_by_ip": ['

                first=1

                for k in "${!ip_count[@]}"; do
                    if (( first == 0 )); then
                        printf ','
                    fi

                    printf '\n    {\n'
                    printf '      "ip": "%s",\n' "$(json_escape "$k")"
                    printf '      "failures": %d\n' "${ip_count[$k]}"
                    printf '    }'

                    first=0
                done

                printf '\n  ],\n'
                printf '  "suspicious_sequences": ['

                first=1

                while IFS=$'\t' read -r s_ip s_user s_cnt s_dur s_first s_succ; do
                    [[ -z "$s_ip" ]] && continue

                    if [[ ! "$s_cnt" =~ ^(0|[1-9][0-9]*)$ ||
                          ! "$s_dur" =~ ^(0|[1-9][0-9]*)$ ]]; then
                        echo "Error: Invalid sequence metrics." >&2
                        exit 1
                    fi

                    if (( first == 0 )); then
                        printf ','
                    fi

                    printf '\n    {\n'
                    printf '      "ip": "%s",\n' "$(json_escape "$s_ip")"
                    printf '      "username": "%s",\n' "$(json_escape "$s_user")"
                    printf '      "failures": %s,\n' "$s_cnt"
                    printf '      "duration_seconds": %s\n' "$s_dur"
                    printf '    }'

                    first=0

                done < "$SSH_SEQ_TSV"

                printf '\n  ]\n'

            elif [[ "$category" == "web" ]]; then
                printf '  "total_requests": %d,\n' "$web_total_requests"
                printf '  "unique_client_ips": %d,\n' "$web_unique_ips"
                printf '  "requests_by_url": ['

                first=1

                for row in "${url_request[@]}"; do
                    read -r count url <<< "$row"

                    [[ -z "$url" ]] && continue

                    if (( first == 0 )); then
                        printf ','
                    fi

                    printf '\n    {\n'
                    printf '      "url": "%s",\n' "$(json_escape "$url")"
                    printf '      "requests": %d\n' "$count"
                    printf '    }'

                    first=0
                done

                printf '\n  ]\n'

            else
                echo "Error: Unsupported log category." >&2
                exit 1
            fi

            printf '}\n'

        } > "$tmp_out"

    elif [[ "$EXPORT_FORMAT" == "csv" ]]; then
        {
            printf 'section,key,secondary,metric_1,metric_2,timestamp\n'
            if [[ "$category" == "ssh" ]]; then
                printf 'summary,total_failed_logins,,%d,,\n' "$total_failed"
            elif [[ "$category" == "web" ]]; then
                printf 'summary,total_requests,,%d,,\n' "$web_total_requests"
                printf 'summary,unique_client_ips,,%d,,\n' "$web_unique_ips"
            fi

            for k in "${!ip_count[@]}"; do
                printf 'ssh_failed_by_ip,%s,,%d,,\n' \
                    "$(csv_escape "$k")" \
                    "${ip_count[$k]}"
            done

            while IFS=$'\t' read -r s_ip s_user s_cnt s_dur s_first s_succ; do
                [[ -z "$s_ip" ]] && continue

                if [[ ! "$s_cnt" =~ ^(0|[1-9][0-9]*)$ ||
                      ! "$s_dur" =~ ^(0|[1-9][0-9]*)$ ]]; then
                    echo "Error: Invalid sequence metrics." >&2
                    exit 1
                fi

                printf 'suspicious_sequence,%s,%s,%s,%s,%s\n' \
                    "$(csv_escape "$s_ip")" \
                    "$(csv_escape "$s_user")" \
                    "$s_cnt" \
                    "$s_dur" \
                    "$(csv_escape "$s_succ")"

            done < "$SSH_SEQ_TSV"

            for row in "${url_request[@]}"; do
                read -r count url <<< "$row"

                [[ -z "$url" ]] && continue

                printf 'web_url,%s,,%d,,\n' \
                    "$(csv_escape "$url")" \
                    "$count"
            done

        } > "$tmp_out"
    fi

    # Publish the completed report atomically
    mv -fT -- "$tmp_out" "$out"

    printf '\nReport exported to: %s\n' "$out"
)

if [[ -n "$EXPORT_FORMAT" ]]; then
    write_export "$EXPORT_OUTPUT" >&3
    export_status=$?

    if (( export_status != 0 )); then
        echo "Error: Failed to export report." >&2
        exit 1
    fi
fi
