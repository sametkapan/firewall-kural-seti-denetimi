#!/usr/bin/env bash
# Laboratuvarın bütün süreçlerini ve ağ ad alanlarını kaldırır (yalnızca fwlab-* olanlar).
for n in $(ip netns list | awk '/^fwlab-/{print $1}'); do
  p=$(ip netns pids "$n"); [ -z "$p" ] || kill $p 2>/dev/null; done
sleep 1
for n in $(ip netns list | awk '/^fwlab-/{print $1}'); do
  p=$(ip netns pids "$n"); [ -z "$p" ] || kill -9 $p 2>/dev/null; ip netns del "$n"; done
rm -rf /run/fwlab
