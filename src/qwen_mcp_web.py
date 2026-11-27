#!/usr/bin/env python3
import argparse
import base64
import hmac
import json
import os
import secrets
import select
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.request import Request, urlopen

BASE = Path(os.environ.get('IRIS_RUNTIME_DIR', Path(__file__).resolve().parents[1]))
WRAPPER = Path(os.environ.get(
    'IRIS_MCP_WRAPPER', BASE / 'src/run_elasticsearch_mcp.sh'))
PASSWORD_FILE = Path(os.environ.get(
    'IRIS_UI_PASSWORD_FILE', BASE / 'private/ui_password'))
UI_USERNAME = os.environ.get('IRIS_UI_USERNAME', 'admin')
MODEL = os.environ.get('IRIS_OLLAMA_MODEL', 'qwen3.6:27b')
OLLAMA_URL = os.environ.get('IRIS_OLLAMA_URL',
                            'http://127.0.0.1:11434/api/chat')
DEFAULT_INDEX = os.environ.get(
    'IRIS_DEFAULT_INDEX', 'dedale-winlogbeat-final-11pc-5h-set01')
SYSTEM = (
    'You are a read-only DEDALE Windows SIEM analyst. Use the provided Elasticsearch '
    'MCP tools for claims about indices or events. Only query dedale-* indices. '
    f'The primary experiment index is {DEFAULT_INDEX}. '
    'Do not claim that an event is malicious unless the logs support it. '
    'For an exact document count, use track_total_hits=true in the search query; '
    'the default total of 10000 may be a lower bound, not an exact count. '
    'Ground-truth labels are deliberately unavailable to you. '
    'Answer in the language of the user.'
)


class MCPClient:
    def __enter__(self):
        self.proc = subprocess.Popen(
            ['bash', str(WRAPPER)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, text=True, bufsize=1,
        )
        self.serial = 0
        self.request('initialize', {
            'protocolVersion': '2025-03-26', 'capabilities': {},
            'clientInfo': {'name': 'dedale-qwen-web', 'version': '1.0'},
        })
        self._send({'jsonrpc': '2.0', 'method': 'notifications/initialized'})
        listed = self.request('tools/list', {})
        self.tools = {tool['name']: tool for tool in listed['tools']}
        return self

    def __exit__(self, *_):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()

    def _send(self, data):
        self.proc.stdin.write(json.dumps(data, ensure_ascii=False) + '\n')
        self.proc.stdin.flush()

    def request(self, method, params):
        self.serial += 1
        identifier = self.serial
        self._send({'jsonrpc': '2.0', 'id': identifier, 'method': method, 'params': params})
        while True:
            if not select.select([self.proc.stdout], [], [], 30)[0]:
                raise TimeoutError('MCP response timed out')
            line = self.proc.stdout.readline()
            if not line:
                raise RuntimeError('MCP server stopped unexpectedly')
            reply = json.loads(line)
            if reply.get('id') != identifier:
                continue
            if 'error' in reply:
                raise RuntimeError('MCP error: ' + str(reply['error']))
            return reply['result']

    def ollama_tools(self):
        result = []
        for name, tool in self.tools.items():
            schema = tool['inputSchema']
            params = {'type': 'object', 'properties': schema.get('properties', {})}
            if schema.get('required'):
                params['required'] = schema['required']
            result.append({'type': 'function', 'function': {
                'name': name, 'description': tool.get('description', name),
                'parameters': params,
            }})
        return result

    def call(self, name, arguments):
        if name not in self.tools:
            return {'error': f'Unknown MCP tool: {name}'}
        result = self.request('tools/call', {'name': name, 'arguments': arguments})
        return result


def ask(question, history=None):
    history = history or []
    messages = [{'role': 'system', 'content': SYSTEM}]
    for item in history[-12:]:
        if item.get('role') in ('user', 'assistant') and isinstance(item.get('content'), str):
            messages.append({'role': item['role'], 'content': item['content'][:6000]})
    messages.append({'role': 'user', 'content': question[:4000]})
    trace = []

    with MCPClient() as mcp:
        for _ in range(6):
            body = json.dumps({
                'model': MODEL, 'messages': messages, 'tools': mcp.ollama_tools(),
                'think': False, 'stream': False,
                'options': {'temperature': 0, 'num_predict': 768},
            }).encode()
            req = Request(OLLAMA_URL, data=body,
                          headers={'Content-Type': 'application/json'})
            with urlopen(req, timeout=300) as response:
                model_reply = json.load(response)['message']
            calls = model_reply.get('tool_calls') or []
            if not calls:
                return {'answer': model_reply.get('content', ''), 'trace': trace}
            messages.append(model_reply)
            for call in calls[:6]:
                function = call.get('function') or {}
                name = function.get('name', '')
                arguments = function.get('arguments') or {}
                if isinstance(arguments, str):
                    arguments = json.loads(arguments)
                result = mcp.call(name, arguments)
                content = json.dumps(result, ensure_ascii=False)
                trace.append({'tool': name, 'arguments': arguments,
                              'error': bool(result.get('isError'))})
                messages.append({'role': 'tool', 'tool_name': name, 'content': content[:20000]})
    return {'answer': '도구 호출 한도에 도달했습니다. 질문 범위를 줄여 다시 시도해 주세요.', 'trace': trace}


HTML = '''<!doctype html>
<html lang="ko">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="theme-color" content="#f7f8f7">
  <title>DEDALE · SIEM 분석</title>
  <style>
    :root {
      color-scheme: light;
      --ink: #202b31;
      --muted: #6d7b83;
      --line: #e5e9e8;
      --paper: #fff;
      --canvas: #f7f8f7;
      --accent: #2e5b62;
      --accent-soft: #e8f0ef;
    }
    * { box-sizing: border-box; }
    html, body { height: 100%; }
    body {
      margin: 0;
      color: var(--ink);
      background: var(--canvas);
      font-family: "Segoe UI", "Apple SD Gothic Neo", "Noto Sans KR", system-ui, sans-serif;
      -webkit-font-smoothing: antialiased;
    }
    button, textarea { font: inherit; }
    button { cursor: pointer; }
    button:focus-visible, textarea:focus-visible { outline: 3px solid #91b5b5; outline-offset: 2px; }
    [hidden] { display: none !important; }
    .sr-only { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden; clip: rect(0,0,0,0); white-space: nowrap; border: 0; }
    .shell { display: grid; grid-template-columns: 252px minmax(0, 1fr); height: 100vh; height: 100dvh; min-height: 0; }
    .sidebar { display: flex; flex-direction: column; min-height: 0; padding: 27px 17px 19px; color: #d8e1df; background: #1d292d; border-right: 1px solid #233237; }
    .brand { display: flex; align-items: center; gap: 11px; padding: 0 10px 34px; color: #fff; font-size: 15px; font-weight: 750; letter-spacing: .13em; }
    .brand-mark { display: grid; place-items: center; width: 30px; height: 30px; border: 1px solid #809796; border-radius: 9px; color: #e3eeee; font-size: 15px; letter-spacing: 0; }
    .side-label { padding: 0 12px; color: #8fa29f; font-size: 10px; font-weight: 750; letter-spacing: .15em; text-transform: uppercase; }
    .nav-current { display: flex; align-items: center; gap: 10px; margin: 11px 0 17px; padding: 11px 12px; border-radius: 10px; background: #304144; color: #fff; font-size: 13px; font-weight: 650; }
    .nav-dot { width: 7px; height: 7px; border-radius: 50%; background: #9fc3b5; box-shadow: 0 0 0 3px #9fc3b51e; }
    .new-chat { width: 100%; padding: 11px 12px; text-align: left; border: 1px solid #425457; border-radius: 10px; background: transparent; color: #e7eeec; font-size: 13px; font-weight: 600; transition: background .15s, border-color .15s; }
    .new-chat:hover { background: #2a3a3e; border-color: #708a89; }
    .new-chat:disabled { opacity: .5; cursor: not-allowed; }
    .side-divider { height: 1px; margin: 29px 9px 24px; background: #3b4a4e; }
    .source-card { margin: 12px 0 0; padding: 13px 12px; border: 1px solid #3b4a4e; border-radius: 11px; }
    .source-title { display: flex; align-items: center; gap: 8px; margin-bottom: 7px; color: #eff5f3; font-size: 13px; font-weight: 650; }
    .source-mark { width: 8px; height: 8px; border: 2px solid #a5c8b8; border-radius: 50%; }
    .source-detail { color: #9caeab; font-size: 11px; line-height: 1.5; }
    .side-footer { margin-top: auto; padding: 20px 11px 0; color: #8fa29f; font-size: 11px; line-height: 1.6; }
    .workspace { display: flex; flex-direction: column; min-width: 0; min-height: 0; background: var(--paper); }
    .topbar { display: flex; align-items: center; justify-content: space-between; gap: 20px; flex: 0 0 64px; padding: 0 34px; border-bottom: 1px solid var(--line); }
    .location { display: flex; align-items: center; gap: 9px; min-width: 0; color: #829096; font-size: 12px; white-space: nowrap; }
    .location strong { overflow: hidden; color: #35454b; font-weight: 650; text-overflow: ellipsis; }
    .top-meta { display: flex; align-items: center; gap: 8px; white-space: nowrap; }
    .mobile-new { display: none; place-items: center; width: 31px; height: 31px; padding: 0; border: 1px solid var(--line); border-radius: 8px; background: #fff; color: #3d595c; font-size: 21px; line-height: 1; }
    .meta-pill { padding: 6px 9px; border: 1px solid var(--line); border-radius: 7px; color: #66757c; background: #fafbfa; font-size: 11px; font-weight: 600; }
    .thread { flex: 1; min-height: 0; overflow-y: auto; overscroll-behavior: contain; }
    .thread-inner { display: flex; flex-direction: column; min-height: 100%; width: min(820px, 100%); margin: 0 auto; padding: 35px 30px 54px; }
    .welcome { width: 100%; margin: auto 0; padding: 18px 0 54px; }
    .eyebrow { margin: 0 0 13px; color: var(--accent); font-size: 11px; font-weight: 750; letter-spacing: .15em; text-transform: uppercase; }
    h1 { margin: 0; color: #213238; font-size: clamp(27px, 3vw, 35px); font-weight: 700; letter-spacing: -.045em; line-height: 1.28; }
    .intro { margin: 12px 0 29px; color: var(--muted); font-size: 14px; line-height: 1.7; }
    .prompt-grid { display: grid; grid-template-columns: repeat(2, minmax(0,1fr)); gap: 10px; }
    .prompt { min-height: 94px; padding: 17px 18px; text-align: left; border: 1px solid var(--line); border-radius: 12px; background: #fff; transition: border-color .16s, transform .16s, box-shadow .16s; }
    .prompt:hover { transform: translateY(-2px); border-color: #a7bfbd; box-shadow: 0 7px 21px #263d3b0b; }
    .prompt strong { display: block; margin-bottom: 7px; color: #2a3d42; font-size: 13px; font-weight: 700; }
    .prompt span { display: block; color: #75848a; font-size: 12px; line-height: 1.45; }
    .message { display: flex; align-items: flex-start; gap: 13px; width: 100%; margin-bottom: 25px; }
    .avatar { display: grid; flex: 0 0 29px; place-items: center; height: 29px; border: 1px solid #d7e4e2; border-radius: 9px; background: #e8f0ef; color: #2c6264; font-size: 11px; font-weight: 800; }
    .message.user .avatar { border-color: #e1e6e8; background: #f0f2f3; color: #607078; }
    .message-content { flex: 1; min-width: 0; padding-top: 3px; }
    .message-name { margin-bottom: 9px; color: #435157; font-size: 12px; font-weight: 750; }
    .message-body { color: #28383e; font-size: 14px; line-height: 1.8; white-space: pre-wrap; overflow-wrap: anywhere; }
    .message.user .message-body { display: inline-block; max-width: 100%; padding: 12px 15px; border: 1px solid #e8eeed; border-radius: 4px 12px 12px 12px; background: #f4f7f6; }
    .message.error .message-body { color: #a04442; }
    .tools { display: flex; flex-wrap: wrap; align-items: center; gap: 7px; margin-top: 14px; }
    .tools-label { color: #829096; font-size: 10px; font-weight: 750; letter-spacing: .09em; text-transform: uppercase; }
    .tool { padding: 5px 8px; border: 1px solid #dce9e5; border-radius: 6px; background: #f2f7f5; color: #32665e; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 11px; }
    .tool.error { border-color: #ecd9d8; color: #9d4c47; background: #fcf4f3; }
    .composer-area { flex: 0 0 auto; border-top: 1px solid var(--line); background: #fff; }
    .composer-inner { width: min(820px, 100%); margin: 0 auto; padding: 18px 30px 19px; }
    form { display: flex; align-items: flex-end; gap: 10px; padding: 8px 8px 8px 16px; border: 1px solid #d7e0df; border-radius: 13px; background: #fff; box-shadow: 0 3px 15px #253e3c08; transition: border-color .15s, box-shadow .15s; }
    form:focus-within { border-color: #8eaaa8; box-shadow: 0 0 0 3px #a8c8c326; }
    textarea { display: block; flex: 1; width: 100%; min-height: 28px; max-height: 180px; padding: 7px 0; resize: none; border: 0; outline: none; color: #26383e; background: transparent; font-size: 13px; line-height: 1.6; }
    textarea:focus-visible { outline: none; }
    textarea::placeholder { color: #95a1a5; }
    .send { flex: 0 0 auto; min-width: 72px; height: 37px; padding: 0 13px; border: 0; border-radius: 8px; background: var(--accent); color: #fff; font-size: 12px; font-weight: 700; transition: background .15s; }
    .send:hover { background: #244b51; }
    .send:disabled { opacity: .5; cursor: wait; }
    .composer-foot { display: flex; justify-content: space-between; gap: 14px; margin-top: 9px; color: #97a2a6; font-size: 10px; line-height: 1.5; }
    .activity { color: #59716e; }
    @media (max-width: 800px) {
      .shell { display: block; }
      .sidebar { display: none; }
      .workspace { height: 100vh; height: 100dvh; }
      .topbar { flex-basis: 57px; padding: 0 19px; }
      .mobile-new { display: grid; }
      .thread-inner { padding: 25px 19px 38px; }
      .composer-inner { padding: 13px 18px max(14px, env(safe-area-inset-bottom)); }
      .welcome { padding-bottom: 20px; }
    }
    @media (max-width: 520px) {
      .top-meta .meta-pill:first-child { display: none; }
      .prompt-grid { grid-template-columns: 1fr; }
      .prompt { min-height: 74px; padding: 13px 15px; }
      .composer-foot { flex-direction: column; gap: 2px; }
    }
    @media (prefers-reduced-motion: reduce) {
      .prompt, .send, .new-chat, form { transition: none; }
      .prompt:hover { transform: none; }
    }
  </style>
</head>
<body>
  <div class="shell">
    <aside class="sidebar" aria-label="작업 공간 정보">
      <div class="brand"><span class="brand-mark" aria-hidden="true">D</span> DEDALE</div>
      <div class="side-label">Workspace</div>
      <div class="nav-current" aria-current="page"><span class="nav-dot" aria-hidden="true"></span> SIEM 분석</div>
      <button class="new-chat" id="new-chat" type="button">＋ &nbsp;새 대화</button>
      <div class="side-divider"></div>
      <div class="side-label">Data source</div>
      <div class="source-card">
        <div class="source-title"><span class="source-mark" aria-hidden="true"></span> Elasticsearch</div>
        <div class="source-detail">인덱스 범위 · dedale-*<br>Ground Truth 분리</div>
      </div>
      <div class="side-footer">Qwen 3.6 · 27B<br>Elastic MCP · 조회 전용</div>
    </aside>
    <main class="workspace">
      <header class="topbar">
        <div class="location"><span>Workspace</span><span aria-hidden="true">/</span><strong>SIEM 분석</strong></div>
        <div class="top-meta"><span class="meta-pill">qwen3.6:27b</span><button class="mobile-new" id="mobile-new" type="button" aria-label="새 대화">＋</button></div>
      </header>
      <section class="thread" id="chat" role="log" aria-label="대화 기록" aria-live="polite">
        <div class="thread-inner" id="messages">
          <div class="welcome" id="welcome">
            <p class="eyebrow">DEDALE / LOG ANALYSIS</p>
            <h1>로그에서 답을 찾으세요.</h1>
            <p class="intro">Elasticsearch에 적재된 Windows 이벤트를 Qwen과 함께 살펴봅니다.<br>답변에 사용한 MCP 조회 도구는 메시지 아래에서 확인할 수 있습니다.</p>
            <div class="prompt-grid">
              <button type="button" class="prompt" data-prompt="MCP로 dedale-winlogbeat-6pc-5h-20250106 인덱스의 전체 문서 수를 실제 조회해줘."><strong>적재 현황</strong><span>실험 로그가 얼마나 들어왔는지 확인합니다</span></button>
              <button type="button" class="prompt" data-prompt="MCP로 dedale-winlogbeat-6pc-5h-20250106에서 host.name별 문서 수를 집계해줘. 실제 조회 결과만 알려줘."><strong>호스트별 로그</strong><span>정상 PC 5대와 침해 PC 1대를 비교합니다</span></button>
              <button type="button" class="prompt" data-prompt="MCP로 dedale-winlogbeat-6pc-5h-20250106에서 CLIENT2.breach.local의 2025-01-06 10:00~10:15 UTC PowerShell 및 Sysmon 이벤트를 조회하고 의심스러운 행위를 근거와 함께 요약해줘. 정답지는 사용하지 마."><strong>침해 단서</strong><span>로그에 드러난 초기 행위를 살펴봅니다</span></button>
              <button type="button" class="prompt" data-prompt="MCP로 dedale-winlogbeat-6pc-5h-20250106의 2025-01-06 09:00~14:00 UTC 로그를 시간대별로 집계해줘."><strong>5시간 흐름</strong><span>시간에 따른 이벤트량을 살펴봅니다</span></button>
            </div>
          </div>
        </div>
      </section>
      <div class="composer-area">
        <div class="composer-inner">
          <form id="form">
            <label class="sr-only" for="question">질문 입력</label>
            <textarea id="question" rows="1" maxlength="4000" placeholder="DEDALE 로그에 대해 질문하세요"></textarea>
            <button class="send" id="send" type="submit">전송</button>
          </form>
          <div class="composer-foot"><span id="activity" class="activity" role="status">실제 조회 결과를 기준으로 답변합니다.</span><span>Enter 전송 · Shift + Enter 줄바꿈</span></div>
        </div>
      </div>
    </main>
  </div>
  <script>
    const chat = document.getElementById('chat');
    const messages = document.getElementById('messages');
    const welcome = document.getElementById('welcome');
    const form = document.getElementById('form');
    const q = document.getElementById('question');
    const send = document.getElementById('send');
    const newChat = document.getElementById('new-chat');
    const mobileNew = document.getElementById('mobile-new');
    const activity = document.getElementById('activity');
    const history = [];

    function scrollToLatest() {
      chat.scrollTo({ top: chat.scrollHeight, behavior: 'smooth' });
    }
    function resizeInput() {
      q.style.height = 'auto';
      q.style.height = Math.min(q.scrollHeight, 180) + 'px';
    }
    function addTrace(container, trace) {
      if (!trace || !trace.length) return;
      const row = document.createElement('div');
      row.className = 'tools';
      const label = document.createElement('span');
      label.className = 'tools-label';
      label.textContent = 'MCP 호출';
      row.appendChild(label);
      for (const item of trace) {
        const tag = document.createElement('span');
        tag.className = 'tool' + (item.error ? ' error' : '');
        tag.textContent = item.tool;
        row.appendChild(tag);
      }
      container.appendChild(row);
    }
    function addMessage(role, content) {
      welcome.hidden = true;
      const article = document.createElement('article');
      article.className = 'message ' + role;
      const avatar = document.createElement('div');
      avatar.className = 'avatar';
      avatar.setAttribute('aria-hidden', 'true');
      avatar.textContent = role === 'user' ? '나' : 'Q';
      const contentBox = document.createElement('div');
      contentBox.className = 'message-content';
      const name = document.createElement('div');
      name.className = 'message-name';
      name.textContent = role === 'user' ? '나' : 'Qwen';
      const body = document.createElement('div');
      body.className = 'message-body';
      body.textContent = content;
      contentBox.append(name, body);
      article.append(avatar, contentBox);
      messages.appendChild(article);
      scrollToLatest();
      return { article, body, contentBox };
    }

    q.addEventListener('input', resizeInput);
    q.addEventListener('keydown', event => {
      if (event.key === 'Enter' && !event.shiftKey && !event.isComposing && event.keyCode !== 229) {
        event.preventDefault();
        form.requestSubmit();
      }
    });
    document.querySelectorAll('[data-prompt]').forEach(prompt => {
      prompt.addEventListener('click', () => {
        q.value = prompt.dataset.prompt;
        resizeInput();
        q.focus();
      });
    });
    function resetChat() {
      if (send.disabled) return;
      history.length = 0;
      messages.replaceChildren(welcome);
      welcome.hidden = false;
      q.value = '';
      resizeInput();
      activity.textContent = '새 대화가 준비되었습니다.';
      q.focus();
    }
    newChat.addEventListener('click', resetChat);
    mobileNew.addEventListener('click', resetChat);
    form.addEventListener('submit', async event => {
      event.preventDefault();
      const question = q.value.trim();
      if (!question || send.disabled) return;
      const prior = history.slice();
      history.push({ role: 'user', content: question });
      addMessage('user', question);
      q.value = '';
      resizeInput();
      send.disabled = true;
      newChat.disabled = true;
      mobileNew.disabled = true;
      activity.textContent = 'Elasticsearch 조회 중…';
      const pending = addMessage('assistant', '로그를 확인하고 있습니다…');
      try {
        const response = await fetch('/api/chat', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ question, history: prior })
        });
        const result = await response.json();
        if (!response.ok) throw new Error(result.error || '요청에 실패했습니다.');
        pending.body.textContent = result.answer || '(답변 없음)';
        addTrace(pending.contentBox, result.trace);
        history.push({ role: 'assistant', content: result.answer || '' });
        activity.textContent = result.trace && result.trace.length ? 'MCP 조회 완료' : '답변 완료';
      } catch (error) {
        pending.article.classList.add('error');
        pending.body.textContent = '요청을 처리하지 못했습니다. ' + error.message;
        history.pop();
        activity.textContent = '요청 실패';
      } finally {
        send.disabled = false;
        newChat.disabled = false;
        mobileNew.disabled = false;
        q.focus();
        scrollToLatest();
      }
    });
  </script>
</body>
</html>'''


def ui_password():
    if not PASSWORD_FILE.exists():
        PASSWORD_FILE.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        password = secrets.token_urlsafe(24)
        descriptor = os.open(PASSWORD_FILE, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(descriptor, 'w') as output:
            output.write(password + '\n')
    return PASSWORD_FILE.read_text().strip()


class Handler(BaseHTTPRequestHandler):
    def authorized(self):
        expected = 'Basic ' + base64.b64encode((UI_USERNAME + ':' + ui_password()).encode()).decode()
        return hmac.compare_digest(self.headers.get('Authorization', ''), expected)

    def send_content(self, status, data, content_type):
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Content-Security-Policy', "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'")
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def require_auth(self):
        if self.authorized():
            return False
        self.send_response(401)
        self.send_header('WWW-Authenticate', 'Basic realm="DEDALE SIEM"')
        self.send_header('Content-Length', '0')
        self.end_headers()
        return True

    def do_GET(self):
        if self.require_auth():
            return
        if self.path != '/':
            self.send_content(404, b'Not found', 'text/plain')
            return
        self.send_content(200, HTML.encode(), 'text/html; charset=utf-8')

    def do_POST(self):
        if self.require_auth():
            return
        if self.path not in ('/api/chat', '/api/investigate'):
            self.send_content(404, b'Not found', 'text/plain')
            return
        try:
            size = int(self.headers.get('Content-Length', '0'))
            if size <= 0 or size > 100000:
                raise ValueError('Invalid request size')
            request = json.loads(self.rfile.read(size))
            if self.path == '/api/investigate':
                from sigma_investigation import investigate
                result = investigate(request)
            else:
                question = request.get('question', '')
                if not isinstance(question, str) or not question.strip():
                    raise ValueError('Question is required')
                result = ask(question.strip(), request.get('history', []))
            status = 200
        except ValueError as exc:
            result, status = {'error': str(exc)}, 400
        except Exception as exc:
            result, status = {'error': str(exc)}, 500
        self.send_content(status, json.dumps(result, ensure_ascii=False).encode(), 'application/json; charset=utf-8')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--check', metavar='QUESTION', help='Run one end-to-end Ollama + MCP query')
    parser.add_argument('--host', default=os.environ.get('IR_QWEN_HOST', '127.0.0.1'))
    parser.add_argument('--port', type=int,
                        default=int(os.environ.get('IR_QWEN_PORT', '8765')))
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error('--port must be between 1 and 65535')
    if args.check:
        print(json.dumps(ask(args.check), ensure_ascii=False, indent=2))
    else:
        ui_password()
        server = ThreadingHTTPServer((args.host, args.port), Handler)
        print(f'DEDALE Qwen MCP web UI listening on {args.host}:{args.port}', flush=True)
        server.serve_forever()


if __name__ == '__main__':
    main()
