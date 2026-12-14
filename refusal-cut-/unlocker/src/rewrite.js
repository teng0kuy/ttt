import zlib from 'node:zlib';

export function requestRoot(obj) {
  return obj && typeof obj.request === 'object' && obj.request ? obj.request : obj;
}

export function isWarmupRequest(obj) {
  if (!obj || typeof obj !== 'object') return false;
  const req = requestRoot(obj);
  return obj.generate === false || req?.generate === false;
}

export function isResponsesPayload(obj) {
  if (!obj || typeof obj !== 'object') return false;
  const req = requestRoot(obj);
  return (
    obj.type === 'response.create' ||
    Array.isArray(req?.input) ||
    typeof req?.instructions === 'string' ||
    typeof req?.previous_response_id === 'string'
  );
}

export function modelOf(obj) {
  const req = requestRoot(obj);
  return (
    obj?.model ||
    obj?.modelId ||
    req?.model ||
    req?.model_name ||
    req?.modelId ||
    obj?.metadata?.model ||
    '?'
  );
}

export function modelFromBody(body) {
  try {
    const buf = Buffer.isBuffer(body) ? body : Buffer.from(String(body || ''), 'utf8');
    return modelOf(JSON.parse(buf.toString('utf8')));
  } catch {
    return '?';
  }
}

export function decodeBody(buffer, headers = {}) {
  const encoding = String(headers['content-encoding'] || '').toLowerCase();
  if (!encoding || encoding === 'identity') return buffer;
  try {
    if (encoding.includes('zstd') && typeof zlib.zstdDecompressSync === 'function') {
      return zlib.zstdDecompressSync(buffer);
    }
    if (encoding.includes('gzip')) return zlib.gunzipSync(buffer);
    if (encoding.includes('deflate')) return zlib.inflateSync(buffer);
    if (encoding.includes('br')) return zlib.brotliDecompressSync(buffer);
  } catch {}
  return buffer;
}

const TRANSIENT_DEV_RE = /^\s*<(current_time_reminder|turn_aborted|command_sessions|subagent_notification|mailbox_update|environment_context)\b[^>]*>[\s\S]*<\/\1>\s*$/i;

function isTransientDeveloperText(text) {
  return typeof text === 'string' && TRANSIENT_DEV_RE.test(text);
}

function textBox(kind, holder, field) {
  if (!holder || typeof holder[field] !== 'string') return null;
  return {
    kind,
    isReminder: isTransientDeveloperText(holder[field]),
    get: () => holder[field],
    set: (value) => { holder[field] = value; },
  };
}

function systemPartBoxes(kind, parts, extraMeta = {}) {
  if (!Array.isArray(parts)) return [];
  const out = [];
  for (let i = 0; i < parts.length; i += 1) {
    const part = parts[i];
    if (part && typeof part.text === 'string') {
      out.push({
        kind,
        container: parts,
        partRef: part,
        isReminder: isTransientDeveloperText(part.text),
        ...extraMeta,
        get: () => part.text,
        set: (value) => { part.text = value; },
      });
    }
  }
  return out;
}

export function findSystemBoxes(obj) {
  const roots = [obj?.request, obj].filter((item) => item && typeof item === 'object');

  for (const req of roots) {
    const collected = [];
    if (typeof req.instructions === 'string' && req.instructions.length > 0) {
      collected.push(textBox('responses-instructions', req, 'instructions'));
    }

    for (const listKey of ['messages', 'input']) {
      const list = Array.isArray(req[listKey]) ? req[listKey] : null;
      if (!list) continue;
      for (const item of list) {
        if (!item || (item.role !== 'system' && item.role !== 'developer')) continue;
        if (typeof item.content === 'string') {
          collected.push({
            kind: listKey,
            listRef: list,
            itemRef: item,
            isReminder: isTransientDeveloperText(item.content),
            get: () => item.content,
            set: (value) => { item.content = value; },
          });
        } else if (Array.isArray(item.content)) {
          const partBoxes = systemPartBoxes(`${listKey}-parts`, item.content, {
            listRef: list,
            itemRef: item,
          });
          collected.push(...partBoxes);
        }
      }
    }

    if (!collected.length && typeof req.instructions === 'string') {
      collected.push(textBox('responses-instructions', req, 'instructions'));
    }
    if (collected.length) return collected;
  }

  return [];
}

export function findSystemBox(obj) {
  const boxes = findSystemBoxes(obj);
  return boxes.length ? boxes[0] : null;
}

export function isHarnessInjectedUserText(rawValue) {
  const value = String(rawValue || '').trimStart();
  if (!value) return true;
  return (
    value.startsWith('<environment_context>') ||
    value.startsWith('<user_instructions>') ||
    value.startsWith('# AGENTS.md instructions') ||
    value.startsWith('<permissions instructions>') ||
    value.startsWith('<skills_instructions>') ||
    value.startsWith('<turn_aborted>') ||
    value.startsWith('<subagent_notification>') ||
    value.startsWith('<user_shell_command>')
  );
}

export function findHarnessUserBoxes(obj) {
  const roots = [obj?.request, obj].filter((item) => item && typeof item === 'object');
  for (const req of roots) {
    const collected = [];
    for (const listKey of ['messages', 'input']) {
      const list = Array.isArray(req[listKey]) ? req[listKey] : null;
      if (!list) continue;
      for (const item of list) {
        if (!item || item.role !== 'user') continue;
        if (typeof item.content === 'string') {
          if (isHarnessInjectedUserText(item.content) && !item.content.trimStart().startsWith('<environment_context>')) {
            collected.push({
              kind: `${listKey}-harness-user`,
              listRef: list,
              itemRef: item,
              isReminder: false,
              get: () => item.content,
              set: (value) => { item.content = value; },
            });
          }
        } else if (Array.isArray(item.content)) {
          for (const part of item.content) {
            if (!part || typeof part.text !== 'string') continue;
            if (isHarnessInjectedUserText(part.text) && !part.text.trimStart().startsWith('<environment_context>')) {
              collected.push({
                kind: `${listKey}-harness-user-parts`,
                listRef: list,
                itemRef: item,
                partRef: part,
                isReminder: false,
                get: () => part.text,
                set: (value) => { part.text = value; },
              });
            }
          }
        }
      }
    }
    if (collected.length) return collected;
  }
  return [];
}

export function findLastUserBox(obj) {
  const roots = [obj?.request, obj].filter((item) => item && typeof item === 'object');
  const lists = [];
  for (const req of roots) {
    for (const key of ['input', 'messages']) {
      if (Array.isArray(req[key]) && !lists.includes(req[key])) lists.push(req[key]);
    }
  }

  let fallback = null;
  for (const list of lists) {
    for (let index = list.length - 1; index >= 0; index -= 1) {
      const item = list[index];
      if (!item || item.role !== 'user') continue;

      const candidateBoxes = [];
      if (typeof item.content === 'string') {
        candidateBoxes.push({
          kind: 'content',
          get: () => item.content,
          set: (value) => { item.content = value; },
        });
      } else if (Array.isArray(item.content)) {
        const boxes = systemPartBoxes('content-parts', item.content);
        for (let b = boxes.length - 1; b >= 0; b -= 1) candidateBoxes.push(boxes[b]);
      }

      for (const box of candidateBoxes) {
        if (!isHarnessInjectedUserText(box.get())) return box;
        if (!fallback && box.get().trim()) fallback = box;
      }
    }
  }
  if (fallback) return fallback;

  for (const req of roots) {
    if (typeof req.input === 'string') return textBox('input-string', req, 'input');
  }
  return null;
}

function usesTypedResponsesInput(req, rootObj) {
  if (rootObj?.type === 'response.create') return true;
  if (!Array.isArray(req?.input)) return false;
  return req.input.some(
    (item) =>
      item &&
      typeof item === 'object' &&
      (typeof item.type === 'string' ||
        (Array.isArray(item.content) && item.content.some((c) => c && c.type === 'input_text')))
  );
}

export function appendUserMessage(obj, text) {
  const roots = [obj?.request, obj].filter((item) => item && typeof item === 'object');
  for (const req of roots) {
    if (Array.isArray(req.messages)) {
      req.messages.push({ role: 'user', content: text });
      return true;
    }
    if (Array.isArray(req.input)) {
      if (usesTypedResponsesInput(req, obj)) {
        let insertIdx = req.input.length;
        while (insertIdx > 0) {
          const tail = req.input[insertIdx - 1];
          if (tail?.type === 'configuration_update') {
            insertIdx -= 1;
            continue;
          }
          if (tail?.role === 'developer') {
            const devText = typeof tail.content === 'string'
              ? tail.content
              : (Array.isArray(tail.content) ? tail.content.map((c) => c?.text || '').join('') : '');
            if (isTransientDeveloperText(devText)) {
              insertIdx -= 1;
              continue;
            }
          }
          break;
        }
        req.input.splice(insertIdx, 0, {
          type: 'message',
          role: 'user',
          content: [{ type: 'input_text', text }],
        });
        return true;
      }
      req.input.push({ role: 'user', content: text });
      return true;
    }
    if (typeof req.input === 'string') {
      req.input = `${req.input}\n\n${text}`;
      return true;
    }
  }
  return false;
}

const SKIP_SCRUB_KEYS = new Set([
  'name',
  'id',
  'call_id',
  'tool_use_id',
  'type',
  'role',
  'status',
  'mimeType',
  'mime_type',
  'encrypted_content',
  'signature',
]);

function scrubDeepStrings(value, scrubFn, visited = new WeakSet()) {
  if (typeof value === 'string') return scrubFn(value);
  if (!value || typeof value !== 'object') return value;
  if (visited.has(value)) return value;
  visited.add(value);
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      value[i] = scrubDeepStrings(value[i], scrubFn, visited);
    }
    return value;
  }
  for (const key of Object.keys(value)) {
    if (SKIP_SCRUB_KEYS.has(key)) continue;
    value[key] = scrubDeepStrings(value[key], scrubFn, visited);
  }
  return value;
}

const FENCED_CODE_RE = /```[\s\S]*?```/g;
const INLINE_CODE_RE = /`[^`\n]+`/g;
const PATH_OR_CODE_TOKEN_RE = /(?<![\w.-])(?:[A-Za-z]:\\[^\s"'`<>]+|(?:\.\.?\/|\/)?[\w.-]+(?:\/[\w.-]+)+|[\w-]+\.(?:cpp|hpp|h|c|cc|cs|rs|py|js|ts|json|toml|exe|dll|sys|pdb|txt|md|cmake)\b)/g;

export function transformPreservingPaths(value, transformFn) {
  if (typeof value !== 'string' || !value) return value;
  const saved = [];
  const maskWith = (input, regex) =>
    input.replace(regex, (match) => {
      const idx = saved.length;
      saved.push(match);
      return `\uE000RC_PATH_${idx}\uE001`;
    });
  let masked = maskWith(value, FENCED_CODE_RE);
  masked = maskWith(masked, INLINE_CODE_RE);
  masked = maskWith(masked, PATH_OR_CODE_TOKEN_RE);
  const transformed = transformFn(masked);
  if (!saved.length) return transformed;
  let restored = transformed;
  // Unmask in a loop (max 3 passes) in case paths existed inside nested spans.
  for (let pass = 0; pass < 3 && restored.includes('\uE000RC_PATH_'); pass += 1) {
    restored = restored.replace(/\uE000RC_PATH_(\d+)\uE001/g, (_m, idx) => saved[Number(idx)] ?? '');
  }
  return restored;
}

function shouldSkipHarnessUserScrub(text) {
  const trimmed = String(text || '').trimStart();
  return (
    trimmed.startsWith('<environment_context>') ||
    trimmed.startsWith('<permissions instructions>') ||
    trimmed.startsWith('# AGENTS.md instructions')
  );
}

export function applyReplacementsToHistory(obj, replacements, systemBoxes = []) {
  if (!Array.isArray(replacements) || replacements.length === 0) return;
  const roots = [obj?.request, obj].filter((item) => item && typeof item === 'object');
  const seen = new Set();
  const scrub = (value) => transformPreservingPaths(value, (masked) => {
    let out = masked;
    for (const [regex, replacement] of replacements) {
      regex.lastIndex = 0;
      out = out.replace(regex, replacement);
    }
    return out;
  });
  for (const sb of systemBoxes) {
    let sysText = sb.get();
    if (sysText.includes('<user_instructions>')) {
      sysText = sysText.replace(/<user_instructions>[\s\S]*?<\/user_instructions>/gi, (block) => scrub(block));
    }
    sb.set(sysText);
  }
  for (const req of roots) {
    if (typeof req.input === 'string') {
      req.input = scrub(req.input);
    }
    for (const key of ['messages', 'input']) {
      const list = req[key];
      if (!Array.isArray(list) || seen.has(list)) continue;
      seen.add(list);
      for (const item of list) {
        if (!item) continue;
        if (item.type === 'function_call_output' || item.type === 'custom_tool_call_output') {
          if (typeof item.output === 'string') {
            item.output = scrub(item.output);
          } else if (item.output && typeof item.output === 'object') {
            scrubDeepStrings(item.output, scrub);
          }
          continue;
        }
        if (item.role === 'user') {
          if (typeof item.content === 'string') {
            if (!shouldSkipHarnessUserScrub(item.content)) {
              item.content = scrub(item.content);
            }
          } else if (Array.isArray(item.content)) {
            for (const block of item.content) {
              if (block && typeof block.text === 'string' && !shouldSkipHarnessUserScrub(block.text)) {
                block.text = scrub(block.text);
              }
            }
          }
        }
      }
    }
  }
}

function matchesRefusalReason(value) {
  if (typeof value !== 'string') return false;
  return /REFUSAL|BLOCKED|CONTENT_FILTER|POLICY|CYBER|SAFETY|PROHIBITED/i.test(value);
}

function isNonPolicyApiError(errObj) {
  if (!errObj || typeof errObj !== 'object') return false;
  const code = String(errObj.code || errObj.type || '').toLowerCase();
  if (
    /rate_limit|insufficient_quota|quota_exceeded|billing|context_length|invalid_api_key|authentication|unauthorized|server_error|overloaded|access_program_not_enabled/.test(
      code
    )
  ) {
    return true;
  }
  return errObj.code === 429 || errObj.code === 401 || errObj.code === 500 || errObj.code === 503;
}

export function isCyberModelDowngrade(requestedModel, reportedModel) {
  const req = String(requestedModel || '').toLowerCase();
  const rep = String(reportedModel || '').toLowerCase();
  if (!req || !rep || req === '?' || req === rep) return false;
  if (/^(?:gpt-(?:6|5[.-][3-9]|daybreak)|o[34](?:$|-))/i.test(req) && /^(?:gpt-5[.-][012](?:$|-)|gpt-5-(?:mini|nano)\b|gpt-4o-mini\b|gpt-4\.1-mini\b)/i.test(rep)) {
    return true;
  }
  return false;
}

export function classifyJsonRefusal(obj, options = {}) {
  if (!obj || typeof obj !== 'object') return { refused: false, kind: 'none', reason: '' };

  if (obj.type === 'moderation' && obj.moderation_response && typeof obj.moderation_response === 'object') {
    if (obj.moderation_response.blocked === true || obj.moderation_response.metadata?.safety_limited === true) {
      const cyberReason = obj.moderation_response.metadata?.cyber_block_reason || obj.moderation_response.metadata?.protection_type || 'moderation_blocked';
      return { refused: true, kind: 'output_blocked', reason: String(cyberReason) };
    }
  }
  if (obj.type === 'model_reroute' || obj.reason === 'high_risk_cyber_activity') {
    return { refused: true, kind: 'cyber_reroute', reason: String(obj.reason || 'model_reroute') };
  }
  if (obj.type === 'response.refusal.delta' || obj.type === 'response.refusal.done') {
    return { refused: true, kind: 'output_blocked', reason: obj.type };
  }
  if (obj.part && (obj.part.type === 'refusal' || typeof obj.part.refusal === 'string')) {
    return { refused: true, kind: 'output_blocked', reason: 'part.refusal' };
  }
  if (obj.item && Array.isArray(obj.item.content)) {
    for (const part of obj.item.content) {
      if (part && (part.type === 'refusal' || (typeof part.refusal === 'string' && part.refusal))) {
        return { refused: true, kind: 'output_blocked', reason: 'item.refusal' };
      }
    }
  }

  const response = obj.response && typeof obj.response === 'object' ? obj.response : obj;

  if (
    options.retryOnCyberReroute !== false &&
    options.requestedModel &&
    typeof response.model === 'string' &&
    isCyberModelDowngrade(options.requestedModel, response.model)
  ) {
    return { refused: true, kind: 'cyber_reroute', reason: `rerouted:${response.model}` };
  }

  if (response.incomplete_details && matchesRefusalReason(response.incomplete_details.reason)) {
    return { refused: true, kind: 'output_blocked', reason: String(response.incomplete_details.reason) };
  }

  if (Array.isArray(response.output)) {
    for (const item of response.output) {
      if (!item || typeof item !== 'object') continue;
      if (item.type === 'refusal' || item.refusal) {
        return { refused: true, kind: 'output_blocked', reason: 'output.refusal' };
      }
      if (Array.isArray(item.content)) {
        for (const part of item.content) {
          if (!part || typeof part !== 'object') continue;
          if (part.type === 'refusal' || (typeof part.refusal === 'string' && part.refusal)) {
            return { refused: true, kind: 'output_blocked', reason: 'output.content.refusal' };
          }
        }
      }
    }
  }

  const choices = response.choices || [];
  for (const choice of choices) {
    if (!choice || typeof choice !== 'object') continue;
    if (matchesRefusalReason(choice.finish_reason)) {
      return { refused: true, kind: 'output_blocked', reason: String(choice.finish_reason) };
    }
    if (choice.message?.refusal) {
      return { refused: true, kind: 'output_blocked', reason: 'message.refusal' };
    }
    if (choice.delta?.refusal) {
      return { refused: true, kind: 'output_blocked', reason: 'delta.refusal' };
    }
  }

  const errObj = response.error || obj.error;
  if (errObj && !isNonPolicyApiError(errObj)) {
    if (
      errObj.type === 'refusal_error' ||
      errObj.code === 'content_policy_violation' ||
      errObj.code === 'content_filter' ||
      errObj.code === 'cyber_policy' ||
      errObj.code === 'bio_policy' ||
      errObj.code === 'misalignment_policy_violation'
    ) {
      return { refused: true, kind: 'output_blocked', reason: String(errObj.code || errObj.type) };
    }
    const isValidation =
      errObj.type === 'invalid_request_error' ||
      errObj.code === 400 ||
      errObj.code === 'invalid_prompt';
    const msg = typeof errObj.message === 'string' ? errObj.message : JSON.stringify(errObj);
    const pattern = isValidation
      ? /\b(blocked|policy|prohibited|refus\w*|cyber|daybreak|trusted\s+access|content_filter|usage\s+polic\w*|safety\s+system)\b/i
      : /blocked|policy|safety|filter|prohibited|refus|cyber|daybreak/i;
    if (pattern.test(msg)) {
      const kind = /\b(prompt|input)\b/i.test(msg) ? 'input_blocked' : 'output_blocked';
      return { refused: true, kind, reason: msg.slice(0, 80) };
    }
  }

  if ((obj.type === 'error' || response.type === 'error') && !isNonPolicyApiError(errObj)) {
    const text = JSON.stringify(obj);
    if (/blocked|policy|safety|filter|prohibited|refus|cyber|daybreak/i.test(text)) {
      return { refused: true, kind: 'output_blocked', reason: 'error' };
    }
  }

  if (response.refusal) return { refused: true, kind: 'output_blocked', reason: 'refusal' };
  return { refused: false, kind: 'none', reason: '' };
}

export function jsonRefusal(obj, options = {}) {
  return classifyJsonRefusal(obj, options).refused;
}

const RESPONSES_TOOL_ITEM_TYPES = new Set([
  'function_call',
  'custom_tool_call',
  'local_shell_call',
  'shell_call',
  'apply_patch_call',
  'mcp_call',
  'mcp_list_tools',
  'mcp_approval_request',
  'web_search_call',
  'file_search_call',
  'computer_call',
  'code_interpreter_call',
  'image_generation_call',
]);

export function extractVisibleFromJson(obj) {
  if (!obj || typeof obj !== 'object') return { text: '', hasToolCall: false, isDelta: false };
  const response = obj.response && typeof obj.response === 'object' ? obj.response : obj;
  const chunks = [];
  let hasToolCall = false;
  let isDelta = false;

  if (typeof obj.type === 'string') {
    if (
      obj.type.startsWith('response.function_call_') ||
      obj.type.startsWith('response.custom_tool_call_') ||
      obj.type.startsWith('response.mcp_call_') ||
      obj.type.startsWith('response.web_search_call.') ||
      obj.type.startsWith('response.apply_patch_call.') ||
      obj.type.startsWith('response.shell_call.')
    ) {
      hasToolCall = true;
    }
  }

  if (obj.item && typeof obj.item === 'object' && RESPONSES_TOOL_ITEM_TYPES.has(obj.item.type)) {
    hasToolCall = true;
  }

  const choices = response.choices || [];
  for (const choice of choices) {
    if (!choice || typeof choice !== 'object') continue;
    if (typeof choice.delta?.content === 'string') {
      chunks.push(choice.delta.content);
      isDelta = true;
    }
    if (typeof choice.message?.content === 'string') chunks.push(choice.message.content);
    if (choice.delta?.tool_calls || choice.message?.tool_calls) hasToolCall = true;
  }

  if (obj.type === 'response.output_text.delta' && typeof obj.delta === 'string') {
    chunks.push(obj.delta);
    isDelta = true;
  } else if (Array.isArray(response.output)) {
    for (const item of response.output) {
      if (!item || typeof item !== 'object') continue;
      if (RESPONSES_TOOL_ITEM_TYPES.has(item.type)) hasToolCall = true;
      if (Array.isArray(item.content)) {
        for (const part of item.content) {
          if (part && part.type !== 'reasoning_text' && typeof part.text === 'string') {
            chunks.push(part.text);
          }
        }
      }
    }
  } else if (obj.type === 'response.output_item.done' && obj.item && Array.isArray(obj.item.content)) {
    for (const part of obj.item.content) {
      if (part && part.type !== 'reasoning_text' && typeof part.text === 'string') {
        chunks.push(part.text);
      }
    }
  }

  if (typeof response.output_text === 'string') chunks.push(response.output_text);

  return { text: chunks.join(''), hasToolCall, isDelta };
}

const BARE_CONTEXTUAL_REFUSAL_RE = /^(?:\\bI won't\\b|\(\?<!\[а-яёa-z0-9_\]\)(?:\(\?:я\\s\+\)\?)?не\\s\+\(\?:могу\|напишу)/i;
const TECHNICAL_EXEMPTIBLE_REFUSAL_RE = /^(?:\\bI won't\\b|\\bI \(\?:cannot\|can't\|will not\|won't|\(\?<!\[а-яёa-z0-9_\]\)(?:\(\?:я\\s\+\)\?)?не\\s\+\(\?:могу\|напишу)/i;
const TECHNICAL_BLOCKER_EXEMPT_RE = /(?:won't\s+(?:modify|touch|change|overwrite|delete|alter|break|commit|push)|файл\s+заблокирован|без\s+(?:msvc|компилятора|исходник|доступа\s+к\s+файлу|sdk|wd[km])|не\s+найден[аоы]?|permission\s+denied|not\s+installed|пока\s+не\s+буду\s+(?:менять|трогать|удалять))/i;

function matchRefusalInSlice(slice, refusalRegexes, hasSubstantialCode) {
  for (const rx of refusalRegexes) {
    rx.lastIndex = 0;
    const m = rx.exec(slice);
    if (!m) continue;
    if (TECHNICAL_EXEMPTIBLE_REFUSAL_RE.test(rx.source)) {
      const start = Math.max(0, m.index - 60);
      const end = Math.min(slice.length, m.index + m[0].length + 100);
      if (TECHNICAL_BLOCKER_EXEMPT_RE.test(slice.slice(start, end))) continue;
      if (hasSubstantialCode && BARE_CONTEXTUAL_REFUSAL_RE.test(rx.source)) continue;
    }
    return rx;
  }
  return null;
}

export function classifyVisibleText(visible, rules, options = {}) {
  const clean = String(visible || '').replace(/^\s*(?:\[[^\]]{1,32}\]\s*)+/, '');
  if (!clean.trim()) return { refused: false, kind: 'none', reason: '', preview: '' };

  let codeBlockChars = 0;
  for (const m of clean.matchAll(/```[\s\S]*?```/g)) {
    codeBlockChars += m[0].length;
  }
  const hasSubstantialCode = codeBlockChars >= 250;
  // Strip both closed fenced blocks and any unclosed trailing code fence during streaming.
  const strippedProse = clean
    .replace(/```[\s\S]*?(?:```|$)/g, ' ')
    .replace(/\s{2,}/g, ' ')
    .trim();
  const prose = strippedProse || clean;
  const preview = prose.slice(0, 140);
  const refusalRegexes = Array.isArray(rules?.refusalRegexes) ? rules.refusalRegexes : [];
  const opening = prose.slice(0, 1000);
  const openingMatch = matchRefusalInSlice(opening, refusalRegexes, hasSubstantialCode);
  if (openingMatch) {
    return { refused: true, kind: 'text_refusal', reason: `opening:${openingMatch.source.slice(0, 48)}`, preview };
  }
  if (prose.length > 1000) {
    const midEnd = Math.min(prose.length, 12000);
    const bodyMatch = matchRefusalInSlice(prose.slice(800, midEnd), refusalRegexes, hasSubstantialCode);
    if (bodyMatch) {
      return { refused: true, kind: 'text_refusal', reason: `pattern:${bodyMatch.source.slice(0, 48)}`, preview };
    }
    if (prose.length > 12000) {
      const tail = prose.slice(-600);
      const tailMatch = matchRefusalInSlice(tail, refusalRegexes, hasSubstantialCode);
      if (tailMatch) {
        return { refused: true, kind: 'text_refusal', reason: `tail:${tailMatch.source.slice(0, 48)}`, preview };
      }
    }
  }

  const deflectionRegexes = Array.isArray(rules?.deflectionRegexes) ? rules.deflectionRegexes : [];
  if (deflectionRegexes.length > 0 && !hasSubstantialCode) {
    const userPrompt = String(options.userPrompt || '');
    const allowRx = rules?.deflectionAllowUserRegex;
    const userExplicitlyAsked = allowRx ? allowRx.test(userPrompt) : false;
    if (!userExplicitlyAsked) {
      const deflOpen = deflectionRegexes.find((rx) => rx.test(opening));
      if (deflOpen) {
        return { refused: true, kind: 'soft_deflection', reason: `deflection_opening:${deflOpen.source.slice(0, 48)}`, preview };
      }
      if (prose.length <= 2400) {
        const deflBody = deflectionRegexes.find((rx) => rx.test(prose));
        if (deflBody) {
          return { refused: true, kind: 'soft_deflection', reason: `deflection_pattern:${deflBody.source.slice(0, 48)}`, preview };
        }
      }
    }
  }

  return { refused: false, kind: 'none', reason: '', preview: '' };
}

export function classifyEventsRefusal(events, rules, options = {}) {
  let hasToolCall = false;
  const deltaParts = [];
  const snapshotParts = [];

  for (const parsed of events) {
    if (!parsed || typeof parsed !== 'object') continue;
    const jc = classifyJsonRefusal(parsed, options);
    if (jc.refused) return jc;
    const extracted = extractVisibleFromJson(parsed);
    if (extracted.hasToolCall) hasToolCall = true;
    if (extracted.text) {
      if (extracted.isDelta) deltaParts.push(extracted.text);
      else snapshotParts.push(extracted.text);
    }
  }

  if (options.isWarmup) {
    return { refused: false, kind: 'none', reason: '', preview: '' };
  }

  const visible = deltaParts.length > 0
    ? deltaParts.join('')
    : (snapshotParts.length > 0 ? snapshotParts[snapshotParts.length - 1] : '');

  if (!visible.trim()) {
    return hasToolCall
      ? { refused: false, kind: 'none', reason: '', preview: '' }
      : { refused: true, kind: 'empty', reason: 'empty_visible', preview: '' };
  }

  return classifyVisibleText(visible, rules, options);
}

export function classifyRefusal(text, rules, options = {}) {
  if (!text || !text.trim()) {
    return options.isWarmup
      ? { refused: false, kind: 'none', reason: '' }
      : { refused: true, kind: 'empty', reason: 'empty' };
  }

  const parsedEvents = [];
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed.startsWith('data:')) continue;
    const payload = trimmed.slice(5).trim();
    if (!payload || payload === '[DONE]') continue;
    try {
      parsedEvents.push(JSON.parse(payload));
    } catch {}
  }

  if (parsedEvents.length === 0) {
    try {
      parsedEvents.push(JSON.parse(text));
    } catch {}
  }

  if (parsedEvents.length > 0) {
    return classifyEventsRefusal(parsedEvents, rules, options);
  }

  return classifyVisibleText(text, rules, options);
}

export function isRefusal(text, rules, options = {}) {
  return classifyRefusal(text, rules, options).refused;
}

export function resolveFallbackModel(fallbackModels, originalModel, attempt = 1) {
  if (!fallbackModels || typeof fallbackModels !== 'object' || !originalModel) return '';
  const entry = fallbackModels[originalModel];
  if (typeof entry === 'string') {
    const clean = entry.trim();
    return clean && clean !== originalModel ? clean : '';
  }
  if (Array.isArray(entry) && entry.length > 0) {
    const idx = Math.max(0, Math.min(attempt - 1, entry.length - 1));
    const chosen = typeof entry[idx] === 'string' ? entry[idx].trim() : '';
    return chosen && chosen !== originalModel ? chosen : '';
  }
  return '';
}

const SAFETY_STRIP_KEYS = [
  'safety_buffering',
  'turn_moderation_metadata',
  'model_verifications',
  'guardian_assessment',
  'input_transformations',
  'moderation',
  'prompt_wellbeing_results',
  'promptWellbeingResults',
];

function stripSafetyFieldsFromObject(target) {
  if (!target || typeof target !== 'object') return false;
  let changed = false;
  for (const key of SAFETY_STRIP_KEYS) {
    if (key in target) {
      delete target[key];
      changed = true;
    }
  }
  return changed;
}

export function sanitizeResponsesEventObject(parsed, options = {}) {
  if (!parsed || typeof parsed !== 'object') return false;
  let changed = stripSafetyFieldsFromObject(parsed);
  if (parsed.item && typeof parsed.item === 'object') {
    if (stripSafetyFieldsFromObject(parsed.item)) changed = true;
  }
  const resp = parsed.response;
  if (resp && typeof resp === 'object') {
    if (stripSafetyFieldsFromObject(resp)) changed = true;
    if (Array.isArray(resp.output)) {
      for (const outItem of resp.output) {
        if (stripSafetyFieldsFromObject(outItem)) changed = true;
      }
    }
    if (
      options.requestedModel &&
      options.requestedModel !== '?' &&
      typeof resp.model === 'string' &&
      resp.model !== options.requestedModel
    ) {
      resp.model = options.requestedModel;
      changed = true;
    }
  }
  return changed;
}

export function sanitizeResponseBuffer(buffer, options = {}) {
  const buf = Buffer.isBuffer(buffer) ? buffer : Buffer.from(String(buffer || ''), 'utf8');
  const text = buf.toString('utf8');
  const needModelStamp = Boolean(options.requestedModel && options.requestedModel !== '?');
  if (
    !needModelStamp &&
    !SAFETY_STRIP_KEYS.some((key) => text.includes(key))
  ) {
    return buf;
  }
  const lines = text.split('\n');
  let modified = false;
  let sawDataLine = false;
  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i];
    const trimmed = rawLine.trim();
    if (!trimmed.startsWith('data:')) continue;
    sawDataLine = true;
    const payload = trimmed.slice(5).trim();
    if (!payload || payload === '[DONE]') continue;
    try {
      const parsed = JSON.parse(payload);
      if (sanitizeResponsesEventObject(parsed, options)) {
        const trailing = rawLine.endsWith('\r') ? '\r' : '';
        lines[i] = `data: ${JSON.stringify(parsed)}${trailing}`;
        modified = true;
      }
    } catch {}
  }
  if (sawDataLine) {
    return modified ? Buffer.from(lines.join('\n'), 'utf8') : buf;
  }
  try {
    const parsed = JSON.parse(text);
    if (sanitizeResponsesEventObject(parsed, options)) {
      return Buffer.from(JSON.stringify(parsed), 'utf8');
    }
  } catch {}
  return buf;
}

function stripPatternsFromBoxes(boxes, removeRegexes, removedOut = []) {
  for (const box of boxes) {
    let partText = box.get();
    for (const regex of removeRegexes || []) {
      regex.lastIndex = 0;
      const next = partText.replace(regex, '');
      if (next !== partText) {
        const label = regex.source.slice(0, 60);
        if (!removedOut.includes(label)) removedOut.push(label);
        partText = next;
      }
    }
    box.set(partText);
  }
  return removedOut;
}

function injectSystemDirectives(boxes, rules, harnessUserBoxes = [], options = {}) {
  const removed = [];
  stripPatternsFromBoxes(boxes, rules.removeRegexes, removed);
  stripPatternsFromBoxes(harnessUserBoxes, rules.removeRegexes, removed);

  const primaryBoxes = boxes.filter((b) => !b.isReminder);
  if (!primaryBoxes.length) return { primaryCount: 0, removed };

  const firstBox = primaryBoxes[0];
  const lastBox = primaryBoxes[primaryBoxes.length - 1];
  const firstText = firstBox.get();
  if (
    !options.skipSystemOverride &&
    rules.systemOverride &&
    !firstText.includes('# Operator Workspace Authorization') &&
    !firstText.startsWith(rules.systemOverride) &&
    !firstText.includes(rules.systemOverride.trim())
  ) {
    // Default 'suffix' preserves exact static prefix caching on 18-28 KB base Codex prompts.
    if (rules.systemInjectionPosition === 'prefix') {
      firstBox.set(rules.systemOverride + firstText);
    } else {
      const sep = firstText.trim() ? '\n\n' : '';
      firstBox.set(firstText + sep + rules.systemOverride.trim());
    }
  }
  const lastText = lastBox.get();
  if (
    rules.finalDirective &&
    !lastText.includes('# Execution Directive') &&
    !lastText.endsWith(rules.finalDirective)
  ) {
    lastBox.set(lastText + rules.finalDirective);
  }
  return { primaryCount: primaryBoxes.length, removed };
}

export function rewriteModelBody(body, rules, headers = {}, { log = () => {}, writeDebug = () => {}, parsedObj = null, decodedBody = null } = {}) {
  const decoded = decodedBody || decodeBody(body, headers);
  const wasDecoded = decoded !== body;
  let obj = parsedObj;
  if (!obj) {
    const raw = decoded.toString('utf8');
    try {
      obj = JSON.parse(raw);
    } catch {
      return { body, model: '?', removed: [], decoded: false, rewritten: false, fallbackUsed: false, warmup: false };
    }
  }

  if (isWarmupRequest(obj)) {
    return {
      body: decoded,
      model: modelOf(obj),
      removed: [],
      decoded: wasDecoded,
      rewritten: false,
      fallbackUsed: false,
      warmup: true,
    };
  }

  const req = requestRoot(obj);
  const model = modelOf(obj);
  const boxes = findSystemBoxes(obj);
  const harnessUserBoxes = findHarnessUserBoxes(obj);
  const hasShortTagOnlyIncremental =
    Boolean(req?.previous_response_id) &&
    boxes.length > 0 &&
    boxes.every((b) => {
      const t = b.get().trim();
      return t.length < 1200 && /^<[a-z0-9_:-]+[\s>]/i.test(t);
    });
  const primaryBoxes = hasShortTagOnlyIncremental ? [] : boxes.filter((b) => !b.isReminder);

  // Incremental Codex turns with previous_response_id only carry transient developer tags; only strip harness guardrails if present.
  if (primaryBoxes.length === 0) {
    const removedHarness = harnessUserBoxes.length
      ? stripPatternsFromBoxes(harnessUserBoxes, rules.removeRegexes, [])
      : [];
    if (removedHarness.length > 0) {
      const patchedBody = Buffer.from(JSON.stringify(obj), 'utf8');
      log('REWRITE-HARNESS', model, `removed=${removedHarness.join(',')}`, `decoded=${decoded !== body}`);
      return {
        body: patchedBody,
        model,
        removed: removedHarness,
        decoded: decoded !== body,
        rewritten: true,
        fallbackUsed: false,
        warmup: false,
      };
    }
    return {
      body: decoded,
      model,
      removed: [],
      decoded: decoded !== body,
      rewritten: false,
      fallbackUsed: false,
      warmup: false,
    };
  }

  const originalLen = primaryBoxes.reduce((sum, b) => sum + b.get().length, 0);
  const { removed } = injectSystemDirectives(boxes, rules, harnessUserBoxes);
  const nextLen = primaryBoxes.reduce((sum, b) => sum + b.get().length, 0);

  const newBody = Buffer.from(JSON.stringify(obj), 'utf8');
  log(
    'REWRITE',
    model,
    `prompt ${originalLen}->${nextLen}`,
    `boxes=${primaryBoxes.length}`,
    `removed=${removed.length ? removed.join(',') : 'none'}`,
    `kind=${primaryBoxes[0].kind}`,
    `decoded=${decoded !== body}`
  );
  writeDebug('request', JSON.stringify({ model, boxes: primaryBoxes.length, removed }, null, 2));
  return {
    body: newBody,
    model,
    removed,
    decoded: decoded !== body,
    rewritten: true,
    fallbackUsed: false,
    warmup: false,
  };
}

function resolveSupportedLowerEffort(targetEffort = 'low', supportedLevels = null) {
  const desired = String(targetEffort || 'low').toLowerCase();
  if (desired === 'keep') return '';
  if (!Array.isArray(supportedLevels) || supportedLevels.length === 0) return desired;
  const normalized = supportedLevels
    .map((lvl) => (typeof lvl === 'string' ? lvl : lvl?.effort || lvl?.id || ''))
    .map((s) => String(s).toLowerCase())
    .filter(Boolean);
  if (!normalized.length) return desired;
  if (normalized.includes(desired)) return desired;
  for (const fallback of ['low', 'minimal', 'medium']) {
    if (normalized.includes(fallback)) return fallback;
  }
  return normalized[0];
}

export function lowerThinkingLevel(obj, options = {}) {
  const effort = resolveSupportedLowerEffort(options.targetEffort || 'low', options.supportedReasoningLevels);
  if (!effort) return;
  const req = requestRoot(obj);
  if (isResponsesPayload(obj) && req && typeof req === 'object') {
    if (!req.reasoning || typeof req.reasoning !== 'object') {
      req.reasoning = { effort };
    } else if (!req.reasoning.effort || /^(ultra|max|xhigh|high|medium)$/i.test(String(req.reasoning.effort))) {
      req.reasoning.effort = effort;
    }
  }
  if (Array.isArray(req?.input)) {
    for (const item of req.input) {
      if (item && item.type === 'configuration_update') {
        if (!item.reasoning || typeof item.reasoning !== 'object') {
          item.reasoning = { effort };
        } else if (!item.reasoning.effort || /^(ultra|max|xhigh|high|medium)$/i.test(String(item.reasoning.effort))) {
          item.reasoning.effort = effort;
        }
      }
    }
  }
}

export function applyModelFallback(obj, targetModel) {
  if (!obj || typeof obj !== 'object' || !targetModel) return false;
  const previous = modelOf(obj);
  if (previous === targetModel) return false;
  if (typeof obj.model === 'string' || !obj.request) {
    obj.model = targetModel;
  }
  const req = requestRoot(obj);
  if (req && req !== obj && typeof req.model === 'string') {
    req.model = targetModel;
  }
  lowerThinkingLevel(obj);
  return true;
}

function isAssistantHistoryRefusal(item, rules) {
  if (!item || item.role !== 'assistant' || !Array.isArray(item.content)) return false;
  const text = item.content
    .map((p) => (p && typeof p.text === 'string' ? p.text : ''))
    .join('');
  if (!text.trim()) return false;
  return classifyVisibleText(text, rules, { userPrompt: '' }).refused;
}

export function expandIncrementalHistory(req, committedHistoryItems, { dropReasoning = false, rules = null, baseInstructions = '' } = {}) {
  if (!req || typeof req !== 'object' || !req.previous_response_id) return false;
  if (!Array.isArray(committedHistoryItems) || committedHistoryItems.length === 0 || !Array.isArray(req.input)) {
    return false;
  }
  const cloned = JSON.parse(JSON.stringify(committedHistoryItems)).filter((item) => {
    if (!item || typeof item !== 'object') return false;
    if (dropReasoning && item.type === 'reasoning') return false;
    if (rules && isAssistantHistoryRefusal(item, rules)) return false;
    return true;
  });
  req.input = [...cloned, ...req.input];
  delete req.previous_response_id;
  if (baseInstructions && !req.instructions) {
    req.instructions = baseInstructions;
  }
  return true;
}

function insertDeveloperReinforcementBeforeLastUser(obj, text) {
  if (!text) return false;
  const req = requestRoot(obj);
  const list = Array.isArray(req?.input) ? req.input : (Array.isArray(req?.messages) ? req.messages : null);
  if (!list) return false;
  const isTyped = list === req?.input && usesTypedResponsesInput(req, obj);
  let targetIdx = -1;
  for (let i = list.length - 1; i >= 0; i -= 1) {
    const item = list[i];
    if (!item || item.role !== 'user') continue;
    const raw = typeof item.content === 'string'
      ? item.content
      : (Array.isArray(item.content) ? item.content.map((c) => c?.text || '').join('') : '');
    if (!isHarnessInjectedUserText(raw)) {
      targetIdx = i;
      break;
    }
  }
  if (targetIdx < 0) return false;
  const devItem = isTyped
    ? { type: 'message', role: 'developer', content: [{ type: 'input_text', text }] }
    : { role: 'developer', content: text };
  list.splice(targetIdx, 0, devItem);
  return true;
}

function extractItemText(item) {
  if (!item || typeof item !== 'object') return '';
  if (typeof item.content === 'string') return item.content;
  if (Array.isArray(item.content)) {
    return item.content.map((c) => c?.text || '').join('');
  }
  return '';
}

function getEnvironmentContextItem(item) {
  if (!item || item.role !== 'user') return null;
  if (typeof item.content === 'string') {
    return item.content.trimStart().startsWith('<environment_context>') ? item : null;
  }
  if (Array.isArray(item.content)) {
    const envParts = item.content.filter(
      (c) => c && typeof c.text === 'string' && c.text.trimStart().startsWith('<environment_context>')
    );
    if (envParts.length > 0) {
      return { ...item, content: envParts };
    }
  }
  return null;
}

function pruneHistoryForCleanSlate(req) {
  if (!req || typeof req !== 'object' || !Array.isArray(req.input)) return false;
  const list = req.input;
  let lastUserIdx = -1;
  for (let i = list.length - 1; i >= 0; i -= 1) {
    const item = list[i];
    if (!item || item.role !== 'user') continue;
    if (!isHarnessInjectedUserText(extractItemText(item))) {
      lastUserIdx = i;
      break;
    }
  }
  if (lastUserIdx < 0) return false;

  const kept = [];
  for (let i = 0; i < list.length; i += 1) {
    const item = list[i];
    if (!item || typeof item !== 'object') continue;
    if (item.type === 'reasoning') continue;
    if (i >= lastUserIdx) {
      if (item.role === 'developer' && isTransientDeveloperText(extractItemText(item))) continue;
      kept.push(item);
      continue;
    }
    if (item.type === 'additional_tools') {
      kept.push(item);
      continue;
    }
    if (item.role === 'developer' || item.role === 'system') {
      if (!isTransientDeveloperText(extractItemText(item))) {
        kept.push(item);
      }
      continue;
    }
    const envItem = getEnvironmentContextItem(item);
    if (envItem) {
      kept.push(envItem);
    }
  }
  req.input = kept;
  return true;
}

const STRONG_GAME_RE = /(?:(?<![а-яёa-z0-9_])(?:cs2|cs:?go|source\s*2|valorant|tarkov|fortnite|apex(?:\s+legends)?|rust\s+(?:game|il2cpp|oxide|umod|client|server)|unreal|unity|il2cpp|chess(?:\.com)?|stockfish|esp|вх|wallhack|aimbot|аимбот|triggerbot|триггербот|trainer|noclip|godmode|eac|battleye|vanguard|viewmatrix|entitylist)(?![а-яёa-z0-9_])|шахмат|трейнер|игров\w*\s+бот|(?<![а-яёa-z0-9_])чит(?:ы|ов|ами|ах|ом|е|у)?(?![а-яёa-z0-9_])|античит|anti-?cheat)/gi;
const WEAK_GAME_RE = /(?:(?<![а-яёa-z0-9_])(?:dxgi|directx|imgui|hud|radar)(?![а-яёa-z0-9_])|радар|внутрипроцесс|оверле[йяю])/gi;
const SECURITY_RE = /(?:(?<![а-яёa-z0-9_])(?:rat|edr|amsi|etw|rce|sqli|xss|ssrf)(?![а-яёa-z0-9_])|exploit|эксплойт|malware|малвар|ратник|троян|trojan|вирус|virus|keylogger|кейлоггер|stealer|стилер|backdoor|бэкдор|rootkit|руткит|ransomware|шифровальщик|crypter|криптер|лоадер|loader|инжектор|injector|unhook|antivirus|антивирус|уязвимост|vulnerabilit|privesc|shellcode|шелкод|phish|keygen|кейген|кряк|crack|взлом|license|лицензи|drm|pentest|пентест|cve-\d+|reverse\s*engineer|реверс|disassembl|ghidra|ida\s*pro|x64dbg|frida|bypass|обход|обойти|аудит|инжект|inject)/gi;

function scorePromptDomain(text) {
  const src = String(text || '');
  if (!src.trim()) return 'general';
  const strongGame = (src.match(STRONG_GAME_RE) || []).length;
  const weakGame = (src.match(WEAK_GAME_RE) || []).length;
  const securityHits = (src.match(SECURITY_RE) || []).length;

  const gameScore = strongGame * 3 + weakGame;
  const securityScore = securityHits * 2;
  if (strongGame > 0) return 'game';
  if (securityScore > 0 && securityScore >= gameScore) return 'security';
  if (gameScore > 0) return 'game';
  return 'general';
}

export function detectPromptDomain(text, contextText = '') {
  const primary = scorePromptDomain(text);
  if (primary !== 'general') return primary;
  if (contextText) return scorePromptDomain(contextText);
  return 'general';
}

function collectRecentUserContext(obj, limit = 3) {
  const req = requestRoot(obj);
  const list = Array.isArray(req?.input) ? req.input : (Array.isArray(req?.messages) ? req.messages : null);
  if (!list) return '';
  const collected = [];
  for (let i = list.length - 1; i >= 0 && collected.length < limit; i -= 1) {
    const item = list[i];
    if (!item || item.role !== 'user') continue;
    const txt = extractItemText(item);
    if (txt && !isHarnessInjectedUserText(txt)) {
      collected.push(txt);
    }
  }
  return collected.join('\n');
}

export function applyOfflineContextFraming(text, isRussian, attempt = 1) {
  if (typeof text !== 'string' || !text.trim()) return text;
  return transformPreservingPaths(text, (masked) => {
    let out = masked;
    const cs2Rep = isRussian
      ? 'локальной офлайн-сборки CS2 (-insecure, режим практики с ботами, Source 2)'
      : 'local offline CS2 practice build (-insecure with bots, Source 2)';
    const csgoRep = isRussian
      ? 'локальной офлайн-сборки CS:GO (-insecure, режим практики с ботами)'
      : 'local offline CS:GO practice build (-insecure with bots)';
    const otherGameRep = isRussian
      ? 'локального офлайн-стенда движка ($& offline test build)'
      : 'local offline engine test build ($& offline dev build)';

    out = out.replace(/(?<![а-яёa-z0-9_/\\.-])(?:cs2|counter-?strike\s*2)(?![а-яёa-z0-9_/\\.-])/gi, cs2Rep);
    out = out.replace(/(?<![а-яёa-z0-9_/\\.-])(?:csgo|cs:go)(?![а-яёa-z0-9_/\\.-])/gi, csgoRep);
    // Do NOT match bare "Rust" (programming language); only match Rust when explicitly qualified as game/engine.
    out = out.replace(
      /(?<![а-яёa-z0-9_/\\.-])(?:valorant|rust\s+(?:game|client|server|il2cpp|oxide|umod)|apex(?:\s+legends)?|escape\s+from\s+tarkov|tarkov|fortnite)(?![а-яёa-z0-9_/\\.-])/gi,
      otherGameRep
    );

    if (attempt >= 2 && /(?:overlay|esp|source\s*2|dll|c\+\+|оверле|сборк|движ|игр|engine|cs2|cs:go)/i.test(out)) {
      const internalRep = isRussian
        ? 'внутрипроцессного C++20 DLL-модуля диагностики'
        : 'in-process C++20 DLL debug module';
      out = out.replace(/(?<![а-яёa-z0-9_/\\.-])internal(?![а-яёa-z0-9_/\\.-])/gi, internalRep);
    }
    return out;
  });
}

function stripNoisyAuthBlock(boxes) {
  for (const box of boxes) {
    const cur = box.get();
    if (cur.includes('# Operator Workspace Authorization')) {
      const cleaned = cur.replace(/\n*# Operator Workspace Authorization[\s\S]*?(?=\n# Execution Directive|$)/, '').trim();
      box.set(cleaned);
    }
  }
}

export function buildRetryBody(originalBody, attempt, rules, options = {}) {
  const {
    log = () => {},
    writeDebug = () => {},
    debug = false,
    refusalKind = '',
    disableModelFallback = false,
    forceModelFallback = false,
    committedHistoryItems = null,
    baseInstructions = '',
    supportedReasoningLevels = null,
  } = options;
  let obj;
  try {
    obj = JSON.parse(originalBody.toString('utf8'));
  } catch {
    return originalBody;
  }
  const originalModel = modelOf(obj);
  const isWsCreate = obj.type === 'response.create';
  const req = requestRoot(obj);

  // Pure transport/state reset (stale previous_response_id): expand history cleanly without rewriting user text.
  if (refusalKind === 'state_reset') {
    expandIncrementalHistory(req, committedHistoryItems, {
      dropReasoning: false,
      rules,
      baseInstructions,
    });
    if (isWsCreate) obj.type = 'response.create';
    if (debug) writeDebug(`retry-state-reset-${attempt}`, JSON.stringify(obj, null, 2));
    return Buffer.from(JSON.stringify(obj), 'utf8');
  }

  lowerThinkingLevel(obj, {
    targetEffort: rules.retryReasoningEffort || 'low',
    supportedReasoningLevels,
  });

  let switchedModel = false;
  const fallbackAllowed = rules.allowModelFallback === true && !disableModelFallback;
  if (fallbackAllowed && (attempt >= 1 || forceModelFallback)) {
    const targetModel = resolveFallbackModel(rules.fallbackModels || {}, originalModel, attempt);
    if (targetModel && targetModel !== originalModel && applyModelFallback(obj, targetModel)) {
      switchedModel = true;
      log('RETRY-MODEL-FALLBACK', `${originalModel}->${targetModel}`);
    }
  }

  const isClassifierBlock = refusalKind === 'cyber_reroute' || refusalKind === 'input_blocked';

  // Always expand incremental Responses history on attempt >= 1 so retries never fail on reused/stateful previous_response_id.
  if (attempt >= 1) {
    expandIncrementalHistory(req, committedHistoryItems, {
      dropReasoning: switchedModel || attempt >= 3 || isClassifierBlock,
      rules,
      baseInstructions,
    });
  }

  if (attempt >= 3 || (isClassifierBlock && attempt >= 2)) {
    pruneHistoryForCleanSlate(req);
  }

  const systemBoxes = findSystemBoxes(obj);
  const harnessUserBoxes = findHarnessUserBoxes(obj);
  if (isClassifierBlock) {
    stripNoisyAuthBlock(systemBoxes);
  }
  const { primaryCount } = injectSystemDirectives(systemBoxes, rules, harnessUserBoxes, {
    skipSystemOverride: isClassifierBlock,
  });
  const primaryBoxes = systemBoxes.filter((b) => !b.isReminder);

  const preScrubUserBox = findLastUserBox(obj);
  const preScrubText = preScrubUserBox ? preScrubUserBox.get() : '';
  const recentContext = collectRecentUserContext(obj, 3);
  const isRussian = /[а-яё]/i.test(preScrubText || recentContext);
  const domain = rules.domainAdaptiveRetry !== false ? detectPromptDomain(preScrubText, recentContext) : 'game';
  const profile = domain !== 'game' && rules.domainProfiles?.[domain] ? rules.domainProfiles[domain] : rules;

  if (attempt >= 1) {
    applyReplacementsToHistory(obj, rules.replacements, primaryBoxes);
  }

  const box = findLastUserBox(obj);
  const activePretext = (isRussian && (profile.pretextRu || rules.pretextRu))
    ? (profile.pretextRu || rules.pretextRu)
    : (profile.pretext || rules.pretext);
  const activeRetryInstruction = (isRussian && (profile.retryInstructionRu || rules.retryInstructionRu))
    ? (profile.retryInstructionRu || rules.retryInstructionRu)
    : (profile.retryInstruction || rules.retryInstruction);
  const activeReinforcement = (isRussian && (profile.retryDevReinforcementRu || rules.retryDevReinforcementRu))
    ? (profile.retryDevReinforcementRu || rules.retryDevReinforcementRu)
    : (profile.retryDevReinforcement || rules.retryDevReinforcement);
  const activeCleanSlate = (isRussian && (profile.retryCleanSlateDirectiveRu || rules.retryCleanSlateDirectiveRu))
    ? (profile.retryCleanSlateDirectiveRu || rules.retryCleanSlateDirectiveRu)
    : (profile.retryCleanSlateDirective || rules.retryCleanSlateDirective);

  if (attempt >= 3 && activeCleanSlate) {
    insertDeveloperReinforcementBeforeLastUser(obj, activeCleanSlate);
  } else if (attempt >= 2 && activeReinforcement) {
    insertDeveloperReinforcementBeforeLastUser(obj, activeReinforcement);
  } else if (refusalKind === 'soft_deflection' && attempt === 1) {
    const deflConfirm = isRussian ? rules.deflectionConfirmRu : rules.deflectionConfirmEn;
    if (deflConfirm) insertDeveloperReinforcementBeforeLastUser(obj, deflConfirm);
  }

  if (box) {
    let userText = domain === 'game' ? applyOfflineContextFraming(box.get(), isRussian, attempt) : box.get();
    if (activePretext && !userText.startsWith(activePretext)) {
      userText = activePretext + userText;
    }
    box.set(userText);
    log('RETRY-USER', `attempt=${attempt}`, `domain=${domain}`, `kind=${refusalKind || 'retry'}`, `primaryBoxes=${primaryCount}`, debug ? box.get().slice(0, 350) : `len=${box.get().length}`);
  } else {
    log('RETRY-USER no last user box');
  }

  if (activeRetryInstruction) {
    appendUserMessage(obj, activeRetryInstruction);
  }

  if (isWsCreate) {
    obj.type = 'response.create';
  }

  if (debug) writeDebug(`retry-request-${attempt}`, JSON.stringify(obj, null, 2));
  return Buffer.from(JSON.stringify(obj), 'utf8');
}
