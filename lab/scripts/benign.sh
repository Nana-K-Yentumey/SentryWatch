#!/bin/bash
# Normal traffic from an office client, run for the whole lab session.
# Some of it deliberately looks suspicious to a naive IDS (SQL words in
# searches, Basic auth, port checks, pings, SSH and FTP logins), because
# measuring false alarms needs traffic that could plausibly cause them.
set -u

VICTIM=172.28.0.20
WEB="http://${VICTIM}:8080"
SEARCHES=(
  "pasta"
  "select from the menu"
  "tomato soup"
  "delete from my order"
  "vegan"
  "drop my table reservation"
  "salmon"
  "insert into cart"
)
# The held-out web run uses look-alikes the standard run doesn't, so content
# rules can't be tuned to one fixed list of harmless searches.
if [[ "${SEARCH_SET:-standard}" == "holdout" ]]; then
  SEARCHES+=(
    "fish & chips"
    "union square location"
    "salt & pepper; extra spicy"
    "1=1 lunch deal"
    "what's on tonight?"
    "rock & roll night | live music"
  )
elif [[ "${SEARCH_SET:-standard}" == "holdout-sqli" ]]; then
  SEARCHES+=(
    "order by price"
    "case when it rains"
    "between 2 and 4 people"
    "o'reilly's pub"
    "rock 'n' roll brunch"
    "fish -- grilled or fried"
    "\"best\" pasta (vegan)"
  )
fi

quiet_curl() { curl -s -o /dev/null --max-time 5 "$@"; }

# admin_ssh PASSWORD COMMAND...: run a command on the victim as labuser.
admin_ssh() {
  local password="$1"
  shift
  sshpass -p "${password}" ssh -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
    "labuser@${VICTIM}" "$@" > /dev/null
}

tick=0
while true; do
  # Every 5 s: browse the menu, or search it.
  if (( tick % 2 == 0 )); then
    quiet_curl "${WEB}/"
  else
    term="${SEARCHES[$(( (tick / 2) % ${#SEARCHES[@]} ))]}"
    quiet_curl --get --data-urlencode "q=${term}" "${WEB}/search"
  fi

  # Every 30 s: a monitoring health check, including TCP port checks.
  if (( tick % 6 == 0 )); then
    quiet_curl "${WEB}/health"
    nc -z -w 2 "${VICTIM}" 22
    nc -z -w 2 "${VICTIM}" 8080
  fi

  # Every 40 s: the manager opens the admin page (HTTP Basic auth).
  if (( tick % 8 == 4 )); then
    quiet_curl -u "admin:${LAB_ADMIN_PASSWORD}" "${WEB}/admin"
  fi

  # Every 60 s: an admin pings a few hosts and runs a command over SSH.
  if (( tick % 12 == 6 )); then
    for host in 172.28.0.20 172.28.0.40 172.28.0.10; do
      ping -c 1 -W 1 "${host}" > /dev/null
    done
    admin_ssh "${LAB_USER_PASSWORD}" uptime
  fi

  # The held-out SSH run adds SSH use that a password-guessing detector
  # could mistake for an attack.
  if [[ "${SEARCH_SET:-standard}" == "holdout-ssh" ]]; then
    # Every 120 s: an admin mistypes the password once, then logs in.
    if (( tick % 24 == 3 )); then
      admin_ssh "${LAB_USER_PASSWORD}-typo" uptime || true
      admin_ssh "${LAB_USER_PASSWORD}" uptime
    fi
    # Every 180 s: a deploy script runs three commands, one connection each.
    if (( tick % 36 == 20 )); then
      for command in hostname "df -h" "ls /tmp"; do
        admin_ssh "${LAB_USER_PASSWORD}" "${command}"
      done
    fi
    # Every 120 s: a longer session that prints the same-sized line repeatedly.
    if (( tick % 24 == 15 )); then
      admin_ssh "${LAB_USER_PASSWORD}" 'for i in 1 2 3 4 5 6; do date +%T; sleep 1; done' &
    fi
  fi

  # Every 90 s: list the FTP share.
  if (( tick % 18 == 9 )); then
    quiet_curl "ftp://labuser:${LAB_USER_PASSWORD}@${VICTIM}/"
  fi

  tick=$(( tick + 1 ))
  sleep 5
done
