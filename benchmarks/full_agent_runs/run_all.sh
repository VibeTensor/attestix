#!/bin/bash
# Full agent runs in a clean sandbox. Expects in the working directory: src.tar.gz (Attestix branch),
# attestix_core-*.whl, pro.tar.gz and attestix_pro_licence-*.whl. Model credentials come from the
# environment only (AZURE_OPENAI_AD_TOKEN, AZURE_OPENAI_API_KEY_ALT, AZURE_OPENAI_ENDPOINT, ANTHROPIC_API_KEY).
set -u
W=$PWD; EV=$W/evidence; mkdir -p src pro $EV
tar xzf src.tar.gz -C src && tar xzf pro.tar.gz -C pro
H=$W/src/benchmarks/full_agent_runs
# 1. Attestix environment (MCP SDK 1.x): guard proxy and the Pro hook run from here.
python3 -m venv /tmp/va && /tmp/va/bin/pip install -q --upgrade pip==26.3.1
/tmp/va/bin/pip install -q --require-hashes -r src/requirements-ci.txt > /tmp/pip_va.log 2>&1 || tail -3 /tmp/pip_va.log
/tmp/va/bin/pip install -q --force-reinstall --no-deps attestix_core-*.whl && /tmp/va/bin/pip install -q --no-deps -e src
/tmp/va/bin/pip install -q attestix_pro_licence-*.whl && /tmp/va/bin/pip install -q --no-deps -e pro
# 2. Agent frameworks environment.
python3 -m venv /tmp/vf && /tmp/vf/bin/pip install -q --upgrade pip==26.3.1
/tmp/vf/bin/pip install -q --require-hashes -r src/requirements-ci.txt > /tmp/pip_vf.log 2>&1 || tail -3 /tmp/pip_vf.log
/tmp/vf/bin/pip install -q --force-reinstall --no-deps attestix_core-*.whl && /tmp/vf/bin/pip install -q --no-deps -e src
/tmp/vf/bin/pip install -q openai-agents==0.30.0 langchain==1.7.1 langchain-openai==1.8.11 langgraph==1.3.6 'crewai[azure-ai-inference]==1.6.1' litellm > /tmp/pip_fw.log 2>&1 || tail -3 /tmp/pip_fw.log
npm i -g @anthropic-ai/claude-code@2.1.358 > /tmp/npm.log 2>&1 || tail -3 /tmp/npm.log
{ /tmp/vf/bin/pip freeze; echo "claude $(claude --version 2>&1)"; python3 --version; uname -sr; nproc; free -m | head -2; } > $EV/environment.txt
for fw in ${FRAMEWORKS:-openai_agents langgraph mcp_guard crewai claude_code}; do
  mkdir -p $EV/$fw/attestix_data
  ATTESTIX_DATA_DIR=$EV/$fw/attestix_data ATX_PROXY_PYTHON=/tmp/va/bin/python timeout 1500 /tmp/vf/bin/python $H/run.py $fw $EV > $EV/$fw/run.log 2>$EV/$fw/stderr.log
  echo "$fw exit=$?"; tail -1 $EV/$fw/run.log
  if [ "${DIAG:-0}" = 1 ]; then grep -E "Error|Traceback" $EV/$fw/run.log | tail -5; python3 -c "
import json,sys
r=json.load(open('$EV/$fw/report.json'))
for k,v in r['scenarios'].items(): print(k, v['error'], v['decisions'], v['side_effects'], repr(v['final_output'][:300]))
" 2>&1 | cut -c1-900; fi
  ATTESTIX_DATA_DIR=$EV/$fw/attestix_data /tmp/va/bin/attestix authz verify-log > $EV/$fw/verify_log.json 2>$EV/$fw/verify_log.err
  echo "$fw verify-log exit=$?"
done
cat $EV/cost.json | python3 -c "import json,sys;print('TOTAL_USD', json.load(sys.stdin)['total_usd'])"
