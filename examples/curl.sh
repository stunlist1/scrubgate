#!/bin/sh
curl -s -X POST https://scrubgate.stunlist.com/api/scrub \
  -H "Content-Type: application/json" \
  -d '{"text":"Contact jane.doe@example.com, card 4242 4242 4242 4242","reversible":true}'
