#!/bin/bash
mkdir -p /logs/verifier
cd /app && if python /tests/verify.py; then echo 1; else echo 0; fi > /logs/verifier/reward.txt
