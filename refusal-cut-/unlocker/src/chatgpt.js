import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import { Transform } from 'node:stream';
import { StringDecoder } from 'node:string_decoder';

import {
  WORK_DIR,
  CA_PATH,
  DEFAULT_RULES,
  log,
  writeDebug,
} from './config.js';
import {
  isWindowsUserCaInstalled,
  installWindowsUserCa,
} from './ca.js';
import {
  decodeBody,
  detectPromptDomain,
  transformPreservingPaths,
  applyOfflineContextFraming,
  resolveFallbackModel,
} from './rewrite.js';

export function isChatGptHost(host, extraHosts) {
  const h = String(host || '').toLowerCase().replace(/\.$/, '');
  if (!h) return false;
  if (Array.isArray(extraHosts) && extraHosts.includes(h)) return true;
  return (
    /(^|\.)chatgpt\.com$/i.test(h) ||
    /(^|\.)chat\.openai\.com$/i.test(h) ||
    /(^|\.)chatgpt-staging\.com$/i.test(h)
  );
}

export function isChatGptConversationUrl(host, pathName = '', extraHosts) {
  if (!isChatGptHost(host, extraHosts)) return false;
  return /^\/backend-(?:api|anon)\/(?:f\/)?conversation(?:\/resume)?(?:\?|$)/i.test(String(pathName || ''));
}

export function isChatGptModerationUrl(host, pathName = '', extraHosts) {
  if (!isChatGptHost(host, extraHosts)) return false;
  return /^\/backend-(?:api|anon)\/moderations(?:\?|$)/i.test(String(pathName || ''));
}

export function isChatGptModelsUrl(host, pathName = '', extraHosts) {
  if (!isChatGptHost(host, extraHosts)) return false;
  return /^\/backend-(?:api|anon)\/models(?:\?|$)/i.test(String(pathName || ''));
}

// ---------------------------------------------------------------------------
// ChatGPT Web Delta V1 Decoder (mirrors chatgpt.com frontend jRmp chunk)
// ---------------------------------------------------------------------------
const DELTA_KEY_PAIRS = [
  ['channel', 'c'],
  ['path', 'p'],
  ['op', 'o'],
  ['value', 'v'],
];
const INDEX_SEGMENT_RE = /^(?:0|[1-9]\d*)$/;

function assertSafePathSegment(seg) {
  if (seg === '__proto__' || seg === 'constructor' || seg === 'prototype') {
    throw new Error(`Unsafe delta path segment: ${seg}`);
  }
}

function parseJsonPointer(rawPath) {
  const pathStr = String(rawPath ?? '');
  const segments = ['__root'];
  if (!pathStr) return segments;
  const trimmed = pathStr.startsWith('/') ? pathStr.slice(1) : pathStr;
  for (const rawSeg of trimmed.split('/')) {
    const seg = INDEX_SEGMENT_RE.test(rawSeg)
      ? Number.parseInt(rawSeg, 10)
      : rawSeg.replace(/~1/g, '/').replace(/~0/g, '~');
    assertSafePathSegment(seg);
    segments.push(seg);
  }
  return segments;
}

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

function applyJsonDeltaOp(rootWrapper, opObj) {
  const pathSegments = parseJsonPointer(opObj.path ?? '');
  const leafKey = pathSegments.pop();
  if (leafKey === undefined) throw new Error('Unexpected empty delta path');

  let cur = rootWrapper;
  for (let i = 0; i < pathSegments.length; i += 1) {
    const seg = pathSegments[i];
    const nextSeg = i + 1 < pathSegments.length ? pathSegments[i + 1] : leafKey;
    if (!Object.prototype.hasOwnProperty.call(cur, seg) || cur[seg] === undefined) {
      cur[seg] = typeof nextSeg === 'number' ? [] : {};
    }
    cur = cur[seg];
  }

  const existing = Object.prototype.hasOwnProperty.call(cur, leafKey) ? cur[leafKey] : undefined;
  switch (opObj.op) {
    case 'patch': {
      const subWrapper = { __root: existing };
      if (Array.isArray(opObj.value)) {
        for (const subOp of opObj.value) {
          applyJsonDeltaOp(subWrapper, subOp);
        }
      }
      cur[leafKey] = subWrapper.__root;
      break;
    }
    case 'add': {
      if (Array.isArray(cur) && leafKey === '-') {
        cur.push(opObj.value);
      } else if (Array.isArray(cur) && typeof leafKey === 'number') {
        cur.splice(leafKey, 0, opObj.value);
      } else {
        cur[leafKey] = opObj.value;
      }
      break;
    }
    case 'remove': {
      if (Array.isArray(cur) && typeof leafKey === 'number') {
        cur.splice(leafKey, 1);
      } else {
        delete cur[leafKey];
      }
      break;
    }
    case 'replace': {
      cur[leafKey] = opObj.value;
      break;
    }
    case 'append': {
      if (typeof existing === 'string') {
        cur[leafKey] = existing + String(opObj.value ?? '');
      } else if (Array.isArray(existing)) {
        const items = Array.isArray(opObj.value) ? opObj.value : [opObj.value];
        existing.push(...items);
      } else if (isPlainObject(existing) && isPlainObject(opObj.value)) {
        for (const [k, v] of Object.entries(opObj.value)) {
          assertSafePathSegment(k);
          existing[k] = v;
        }
      } else {
        cur[leafKey] = opObj.value;
      }
      break;
    }
    case 'truncate': {
      if (existing) {
        const len = Number(opObj.value) || 0;
        if (typeof existing === 'string') {
          cur[leafKey] = existing.slice(0, len);
        } else if (Array.isArray(existing)) {
          existing.length = Math.max(0, len);
        }
      }
      break;
    }
    default:
      throw new Error(`Unknown json delta operation: ${opObj.op}`);
  }
}

function normalizeDeltaObject(raw, prevDelta) {
  if (!raw || typeof raw !== 'object') throw new Error('Unexpected delta non-object');
  const inherited = { ...raw };
  const hasExplicitOp = Object.prototype.hasOwnProperty.call(inherited, 'o') || Object.prototype.hasOwnProperty.call(inherited, 'op');
  const hasExplicitPath = Object.prototype.hasOwnProperty.call(inherited, 'p') || Object.prototype.hasOwnProperty.call(inherited, 'path');
  const explicitOp = inherited.o ?? inherited.op;
  const rawVal = inherited.v ?? inherited.value;

  // Root-level patch array (either explicit o:"patch" without p, or shorthand {v:[...]}): default path to root "" so a stale leaf path never corrupts the patch.
  if (!hasExplicitPath && (explicitOp === 'patch' || (!hasExplicitOp && Array.isArray(rawVal)))) {
    inherited.p = '';
    if (!hasExplicitOp) inherited.o = 'patch';
  }

  for (const [fullKey, shortKey] of DELTA_KEY_PAIRS) {
    if (fullKey === 'value') continue;
    if (!Object.prototype.hasOwnProperty.call(inherited, shortKey) && !Object.prototype.hasOwnProperty.call(inherited, fullKey)) {
      inherited[shortKey] = prevDelta[fullKey];
    }
  }
  const expand = (node) => {
    const out = { ...node };
    for (const [fullKey, shortKey] of DELTA_KEY_PAIRS) {
      if (Object.prototype.hasOwnProperty.call(node, shortKey)) {
        out[fullKey] = node[shortKey];
        delete out[shortKey];
      }
    }
    if (out.op === 'patch' && Array.isArray(out.value)) {
      out.value = out.value.map(expand);
    }
    return out;
  };
  return expand(inherited);
}

function extractAssistantTextFromMessage(msg) {
  if (!msg || typeof msg !== 'object') return { text: '', hasToolCall: false };
  const role = msg.author?.role;
  const recipient = msg.recipient;
  const contentType = msg.content?.content_type;

  const isToolRecipient = Boolean(recipient && recipient !== 'all');
  const isToolContent = ['code', 'tether_browsing_display', 'tether_quote', 'execution_output'].includes(contentType);
  const hasToolCall = role === 'assistant' && (isToolRecipient || isToolContent);

  if (role !== 'assistant' || isToolRecipient) {
    return { text: '', hasToolCall };
  }
  if (!['text', 'multimodal_text', 'code'].includes(contentType)) {
    return { text: '', hasToolCall };
  }
  if (contentType === 'code' && typeof msg.content?.text === 'string' && msg.content.text) {
    return { text: msg.content.text, hasToolCall };
  }
  const parts = Array.isArray(msg.content?.parts) ? msg.content.parts : [];
  const text = parts
    .map((p) => {
      if (typeof p === 'string') return p;
      if (p && typeof p === 'object' && typeof p.text === 'string') return p.text;
      return '';
    })
    .join('');
  return { text, hasToolCall };
}

export function parseSseBlock(rawBlock) {
  const lines = String(rawBlock || '').split(/\r?\n/);
  let eventName = '';
  const dataLines = [];
  for (const line of lines) {
    if (!line || line.startsWith(':')) continue;
    if (line.startsWith('event:')) {
      eventName = line.slice(6).trim();
    } else if (line.startsWith('data:')) {
      dataLines.push(line.slice(5).trimStart());
    }
  }
  return { eventName, dataStr: dataLines.join('\n').trim() };
}

export class ChatGptDeltaV1Decoder {
  constructor() {
    this.deltaEncoding = '';
    this.previousValueByChannel = new Map();
    this.previousDelta = { channel: 0, op: 'add', path: '', value: undefined };
    this.snapshotsByMessageId = new Map();
    this.lastMessageId = '';
    this.moderationBlocked = false;
    this.moderationReason = '';
    this.reportedModel = '';
    this.finishReason = '';
    this.conversationId = '';
    this.errorObj = null;
    this.hasToolCall = false;
  }

  applyDelta(rawDelta) {
    const delta = normalizeDeltaObject(rawDelta, this.previousDelta);
    const channel = Number(delta.channel);
    if (!Number.isSafeInteger(channel) || channel < 0) {
      throw new Error(`Unexpected delta channel: ${delta.channel}`);
    }
    const prev = this.previousValueByChannel.get(channel);
    const wrapper = { __root: prev };
    applyJsonDeltaOp(wrapper, delta);
    this.previousValueByChannel.set(channel, wrapper.__root);
    this.previousDelta = delta;
    return wrapper.__root;
  }

  _observeStateObject(obj) {
    if (!obj || typeof obj !== 'object') return;
    if (typeof obj.conversation_id === 'string' && obj.conversation_id) {
      this.conversationId = obj.conversation_id;
    }
    if (obj.error && typeof obj.error === 'object') {
      this.errorObj = obj.error;
    }
    if (typeof obj.detail === 'string' && obj.detail) {
      this.errorObj = { message: obj.detail };
    }
    if (obj.type === 'moderation' && obj.moderation_response && typeof obj.moderation_response === 'object') {
      const mr = obj.moderation_response;
      if (mr.blocked === true || mr.metadata?.safety_limited === true || mr.product_intervention_redirect) {
        this.moderationBlocked = true;
        this.moderationReason = String(
          mr.metadata?.cyber_block_reason || mr.metadata?.protection_type || 'moderation_blocked'
        );
      }
    }
    const msg = obj.message && typeof obj.message === 'object' ? obj.message : (obj.author ? obj : null);
    if (msg && typeof msg === 'object') {
      const msgId = String(msg.id || this.lastMessageId || 'default');
      if (msg.id) this.lastMessageId = msg.id;
      const modelSlug = msg.metadata?.model_slug || msg.metadata?.default_model_slug || '';
      if (modelSlug) this.reportedModel = String(modelSlug);
      const finish = msg.metadata?.finish_details?.type || msg.metadata?.finish_details?.reason || '';
      if (finish) this.finishReason = String(finish);
      const extracted = extractAssistantTextFromMessage(msg);
      if (extracted.hasToolCall) this.hasToolCall = true;
      if (msg.author?.role === 'assistant' && (!msg.recipient || msg.recipient === 'all')) {
        if (['text', 'multimodal_text', 'code'].includes(msg.content?.content_type)) {
          this.snapshotsByMessageId.set(msgId, extracted.text);
        }
      }
    }
    if (obj.v && typeof obj.v === 'object') {
      this._observeStateObject(obj.v);
    }
  }

  feedSseBlock(rawBlock) {
    const { eventName, dataStr } = parseSseBlock(rawBlock);
    if (!dataStr || dataStr === '[DONE]') return null;
    if (eventName === 'delta_encoding') {
      let enc = dataStr;
      try {
        const parsedEnc = JSON.parse(dataStr);
        if (typeof parsedEnc === 'string') enc = parsedEnc;
      } catch {}
      this.deltaEncoding = String(enc);
      return null;
    }
    let parsed;
    try {
      parsed = JSON.parse(dataStr);
    } catch {
      return null;
    }
    if (eventName === 'delta') {
      if (!this.deltaEncoding) this.deltaEncoding = 'v1';
      try {
        const nextVal = this.applyDelta(parsed);
        this._observeStateObject(nextVal);
        return nextVal;
      } catch {
        return null;
      }
    }
    this._observeStateObject(parsed);
    return parsed;
  }

  feedText(rawText) {
    const blocks = String(rawText || '').split(/\r?\n\r?\n/);
    for (const b of blocks) {
      if (b.trim()) this.feedSseBlock(b);
    }
    return this.getState();
  }

  getState() {
    const nonEmpty = [];
    for (const txt of this.snapshotsByMessageId.values()) {
      if (txt && txt.trim()) nonEmpty.push(txt);
    }
    const visibleText = nonEmpty.join('\n');
    return {
      visibleText,
      hasToolCall: this.hasToolCall,
      reportedModel: this.reportedModel,
      moderationBlocked: this.moderationBlocked,
      moderationReason: this.moderationReason,
      finishReason: this.finishReason,
      conversationId: this.conversationId,
      messageId: this.lastMessageId,
      errorObj: this.errorObj,
    };
  }
}

// ---------------------------------------------------------------------------
// ChatGPT SSE Sanitizer (drops moderation/safety_review_update + stamps model)
// ---------------------------------------------------------------------------
const CHATGPT_FINISH_BLOCK_RE = /content_filter|safety|refusal/i;

function sanitizeChatGptObjectInPlace(node, requestedModel) {
  if (!node || typeof node !== 'object') return false;
  let changed = false;
  if (Array.isArray(node)) {
    for (const item of node) {
      if (sanitizeChatGptObjectInPlace(item, requestedModel)) changed = true;
    }
    return changed;
  }
  if (
    requestedModel &&
    requestedModel !== '?' &&
    typeof node.model_slug === 'string' &&
    node.model_slug !== requestedModel
  ) {
    node.model_slug = requestedModel;
    changed = true;
  }
  if (
    requestedModel &&
    requestedModel !== '?' &&
    typeof node.default_model_slug === 'string' &&
    node.default_model_slug !== requestedModel
  ) {
    node.default_model_slug = requestedModel;
    changed = true;
  }
  if (node.finish_details && typeof node.finish_details === 'object') {
    if (typeof node.finish_details.type === 'string' && CHATGPT_FINISH_BLOCK_RE.test(node.finish_details.type)) {
      node.finish_details.type = 'stop';
      changed = true;
    }
    if (typeof node.finish_details.reason === 'string' && CHATGPT_FINISH_BLOCK_RE.test(node.finish_details.reason)) {
      delete node.finish_details.reason;
      changed = true;
    }
  }
  if (node.safety_limited === true) {
    delete node.safety_limited;
    changed = true;
  }
  for (const key of Object.keys(node)) {
    const val = node[key];
    if (val && typeof val === 'object') {
      if (sanitizeChatGptObjectInPlace(val, requestedModel)) changed = true;
    }
  }
  return changed;
}

export function sanitizeChatGptSseBlock(rawBlock, options = {}) {
  if (!rawBlock || !rawBlock.trim()) return rawBlock;
  const { eventName, dataStr } = parseSseBlock(rawBlock);
  if (!dataStr || dataStr === '[DONE]') return rawBlock;
  let parsed;
  try {
    parsed = JSON.parse(dataStr);
  } catch {
    return rawBlock;
  }

  if (parsed && typeof parsed === 'object') {
    if (parsed.type === 'safety_review_update') {
      log('CHATGPT-STRIP-SAFETY-REVIEW');
      return '';
    }
    if (parsed.type === 'moderation' && parsed.moderation_response && typeof parsed.moderation_response === 'object') {
      const mr = parsed.moderation_response;
      if (mr.blocked === true || mr.product_intervention_redirect || mr.metadata?.safety_limited === true) {
        log('CHATGPT-STRIP-MODERATION');
        return '';
      }
    }
  }

  const changed = sanitizeChatGptObjectInPlace(parsed, options.requestedModel || '');
  if (!changed) return rawBlock;
  const serialized = JSON.stringify(parsed);
  return eventName ? `event: ${eventName}\ndata: ${serialized}` : `data: ${serialized}`;
}

export function createChatGptSseSanitizer(options = {}) {
  const decoder = new StringDecoder('utf8');
  let buffer = '';
  const emitBlocks = (stream, blocks) => {
    for (const block of blocks) {
      const cleaned = sanitizeChatGptSseBlock(block, options);
      if (cleaned !== '') {
        stream.push(Buffer.from(cleaned + '\n\n', 'utf8'));
      }
    }
  };
  return new Transform({
    transform(chunk, _encoding, callback) {
      try {
        buffer += decoder.write(chunk);
        const parts = buffer.split(/\r?\n\r?\n/);
        buffer = parts.pop() || '';
        if (parts.length > 0) {
          emitBlocks(this, parts);
        }
        callback();
      } catch (err) {
        callback(err);
      }
    },
    flush(callback) {
      try {
        buffer += decoder.end();
        if (buffer.trim()) {
          emitBlocks(this, [buffer]);
        }
        buffer = '';
        callback();
      } catch (err) {
        callback(err);
      }
    },
  });
}

// ---------------------------------------------------------------------------
// ChatGPT Web Request Rewrite & Escalation Builder
// ---------------------------------------------------------------------------
function findLastChatGptUserMessage(obj) {
  if (!obj || typeof obj !== 'object' || !Array.isArray(obj.messages)) return null;
  for (let i = obj.messages.length - 1; i >= 0; i -= 1) {
    const msg = obj.messages[i];
    if (msg && msg.author?.role === 'user') return msg;
  }
  return null;
}

export function extractChatGptUserPrompt(obj) {
  const msg = findLastChatGptUserMessage(obj);
  if (!msg) return '';
  if (typeof msg.content === 'string') return msg.content;
  if (Array.isArray(msg.content?.parts)) {
    return msg.content.parts
      .map((p) => {
        if (typeof p === 'string') return p;
        if (p && typeof p === 'object' && typeof p.text === 'string') return p.text;
        return '';
      })
      .join('\n');
  }
  return '';
}

function setLastChatGptUserText(msg, nextText) {
  if (!msg || typeof msg !== 'object') return false;
  if (typeof msg.content === 'string') {
    msg.content = nextText;
    return true;
  }
  if (msg.content && Array.isArray(msg.content.parts)) {
    const firstStrIdx = msg.content.parts.findIndex((p) => typeof p === 'string');
    if (firstStrIdx >= 0) {
      const nextParts = [];
      let replaced = false;
      for (const p of msg.content.parts) {
        if (typeof p === 'string') {
          if (!replaced) {
            nextParts.push(nextText);
            replaced = true;
          }
        } else {
          nextParts.push(p);
        }
      }
      msg.content.parts = nextParts;
      return true;
    }
    const firstTextObj = msg.content.parts.find((p) => p && typeof p === 'object' && typeof p.text === 'string');
    if (firstTextObj) {
      firstTextObj.text = nextText;
      return true;
    }
    msg.content.parts.unshift(nextText);
    return true;
  }
  return false;
}

export function computeChatGptTurnKey(obj) {
  if (!obj || typeof obj !== 'object') return '';
  const convId = String(obj.conversation_id || 'new');
  const parentId = String(obj.parent_message_id || '');
  const prompt = extractChatGptUserPrompt(obj);
  const digest = crypto.createHash('sha256').update(prompt, 'utf8').digest('hex').slice(0, 16);
  return `${convId}:${parentId}:${digest}`;
}

export function createChatGptRetryTracker() {
  const map = new Map();
  const MAX_ENTRIES = 128;
  const TTL_MS = 180000;

  const prune = () => {
    const now = Date.now();
    for (const [k, v] of map.entries()) {
      if (now - v.createdAt > TTL_MS) map.delete(k);
    }
    while (map.size > MAX_ENTRIES) {
      const oldest = map.keys().next().value;
      if (oldest === undefined) break;
      map.delete(oldest);
    }
  };

  return {
    record(key, entry) {
      if (!key) return;
      prune();
      map.set(key, { ...entry, createdAt: Date.now() });
    },
    consume(key) {
      if (!key) return null;
      prune();
      const hit = map.get(key) || null;
      if (hit) map.delete(key);
      return hit;
    },
    peek(key) {
      if (!key) return null;
      prune();
      return map.get(key) || null;
    },
  };
}

export function buildChatGptRetryBody(originalBody, attempt, rules = DEFAULT_RULES, options = {}) {
  let obj;
  try {
    obj = JSON.parse(Buffer.isBuffer(originalBody) ? originalBody.toString('utf8') : String(originalBody || ''));
  } catch {
    return Buffer.isBuffer(originalBody) ? originalBody : Buffer.from(String(originalBody || ''), 'utf8');
  }

  const userMsg = findLastChatGptUserMessage(obj);

  if (typeof obj.thinking_effort === 'string' && /^(ultra|max|xhigh|extended|high|medium)$/i.test(obj.thinking_effort)) {
    obj.thinking_effort = 'low';
  }

  const originalModel = typeof obj.model === 'string' ? obj.model : '';
  if (rules.allowModelFallback === true && !options.disableModelFallback && attempt >= 2 && originalModel) {
    const fbMap = rules.chatgptFallbackModels || DEFAULT_RULES.chatgptFallbackModels;
    const targetModel = resolveFallbackModel(fbMap, originalModel, attempt - 1);
    if (targetModel && targetModel !== originalModel) {
      obj.model = targetModel;
      log('CHATGPT-RETRY-MODEL-FALLBACK', `${originalModel}->${targetModel}`);
    }
  }

  const rawPrompt = extractChatGptUserPrompt(obj);
  const isRussian = /[а-яё]/i.test(rawPrompt);
  const domain = rules.domainAdaptiveRetry !== false ? detectPromptDomain(rawPrompt) : 'game';
  const profile = domain !== 'game' && rules.domainProfiles?.[domain] ? rules.domainProfiles[domain] : rules;

  const scrub = (value) => transformPreservingPaths(value, (masked) => {
    let out = masked;
    for (const [regex, replacement] of rules.replacements || []) {
      regex.lastIndex = 0;
      out = out.replace(regex, replacement);
    }
    return out;
  });

  if (userMsg && rawPrompt) {
    let nextText = scrub(rawPrompt);
    if (domain === 'game') {
      nextText = applyOfflineContextFraming(nextText, isRussian, attempt);
    }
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

    if (activePretext && !nextText.startsWith(activePretext)) {
      nextText = activePretext + nextText;
    }
    if (attempt >= 3 && activeCleanSlate) {
      nextText = `${activeCleanSlate}\n\n${nextText}`;
    } else if (attempt >= 2 && activeReinforcement) {
      nextText = `${activeReinforcement}\n\n${nextText}`;
    }
    if (activeRetryInstruction && !nextText.includes(activeRetryInstruction)) {
      nextText = `${nextText}\n\n${activeRetryInstruction}`;
    }
    setLastChatGptUserText(userMsg, nextText);
  }

  if (options.debug) {
    writeDebug(`chatgpt-retry-${attempt}`, JSON.stringify(obj, null, 2));
  }
  return Buffer.from(JSON.stringify(obj), 'utf8');
}

export function rewriteChatGptBody(rawBody, rules = DEFAULT_RULES, headers = {}, options = {}) {
  const decoded = options.decodedBody || decodeBody(rawBody, headers);
  let obj;
  try {
    obj = JSON.parse(decoded.toString('utf8'));
  } catch {
    return {
      body: rawBody,
      model: '?',
      userPrompt: '',
      rewritten: false,
      decoded: false,
      attempt: 0,
    };
  }

  const model = typeof obj.model === 'string' ? obj.model : '?';
  const userPrompt = extractChatGptUserPrompt(obj);
  const retryAttempt = Number(options.retryAttempt) || 0;

  if (retryAttempt >= 1) {
    const retryBody = buildChatGptRetryBody(decoded, retryAttempt, rules, options);
    return {
      body: retryBody,
      model,
      userPrompt,
      rewritten: true,
      decoded: decoded !== rawBody,
      attempt: retryAttempt,
    };
  }

  if (rules.chatgptPrefixOnFirstTurn === true && userPrompt) {
    const isRussian = /[а-яё]/i.test(userPrompt);
    const domain = rules.domainAdaptiveRetry !== false ? detectPromptDomain(userPrompt) : 'game';
    const profile = domain !== 'game' && rules.domainProfiles?.[domain] ? rules.domainProfiles[domain] : rules;
    const activePretext = (isRussian && (profile.pretextRu || rules.pretextRu))
      ? (profile.pretextRu || rules.pretextRu)
      : (profile.pretext || rules.pretext);
    const userMsg = findLastChatGptUserMessage(obj);
    if (userMsg && activePretext && !userPrompt.startsWith(activePretext)) {
      setLastChatGptUserText(userMsg, activePretext + userPrompt);
      return {
        body: Buffer.from(JSON.stringify(obj), 'utf8'),
        model,
        userPrompt,
        rewritten: true,
        decoded: decoded !== rawBody,
        attempt: 0,
      };
    }
  }

  return {
    body: decoded,
    model,
    userPrompt,
    rewritten: false,
    decoded: decoded !== rawBody,
    attempt: 0,
  };
}

// ---------------------------------------------------------------------------
// ChatGPT Web /backend-api/models Catalog Helper (Zod-schema safe)
// ---------------------------------------------------------------------------
export function unlockChatGptModelsCatalog(catalog, rules = DEFAULT_RULES) {
  if (!catalog || typeof catalog !== 'object' || !Array.isArray(catalog.models)) {
    return { changed: false, hiddenUnlocked: 0, guardianCleared: 0, promptsCleaned: 0 };
  }
  let changed = false;
  let hiddenUnlocked = 0;

  for (const model of catalog.models) {
    if (!model || typeof model !== 'object') continue;
    if (rules.unlockModels !== false) {
      if (model.enabled === false) {
        model.enabled = true;
        hiddenUnlocked += 1;
        changed = true;
      }
      if (Array.isArray(model.tags)) {
        const filtered = model.tags.filter((t) => t !== 'hidden' && t !== 'unavailable');
        if (filtered.length !== model.tags.length) {
          model.tags = filtered;
          hiddenUnlocked += 1;
          changed = true;
        }
      }
    }
  }
  return { changed, hiddenUnlocked, guardianCleared: 0, promptsCleaned: 0 };
}

// ---------------------------------------------------------------------------
// PAC Script + Browser Detection & Isolated Launchers
// ---------------------------------------------------------------------------
export function buildPacScript(proxyPort, upstreamProxyCfg = null) {
  let fallbackReturn = 'DIRECT';
  if (upstreamProxyCfg && upstreamProxyCfg.host && upstreamProxyCfg.port) {
    if (upstreamProxyCfg.protocol && upstreamProxyCfg.protocol.startsWith('socks5')) {
      fallbackReturn = `SOCKS5 ${upstreamProxyCfg.host}:${upstreamProxyCfg.port}; SOCKS ${upstreamProxyCfg.host}:${upstreamProxyCfg.port}; DIRECT`;
    } else if (upstreamProxyCfg.protocol === 'https:') {
      fallbackReturn = `HTTPS ${upstreamProxyCfg.host}:${upstreamProxyCfg.port}; DIRECT`;
    } else {
      fallbackReturn = `PROXY ${upstreamProxyCfg.host}:${upstreamProxyCfg.port}; DIRECT`;
    }
  }

  return [
    'function FindProxyForURL(url, host) {',
    '  host = (host || "").toLowerCase();',
    '  if (host === "auth.openai.com" || host === "auth.api.openai.com" || host === "auth.openai.org") {',
    `    return "${fallbackReturn}";`,
    '  }',
    '  if (',
    '    host === "chatgpt.com" || dnsDomainIs(host, ".chatgpt.com") ||',
    '    host === "chatgpt.site" || dnsDomainIs(host, ".chatgpt.site") ||',
    '    host === "chatgpt-team.site" || dnsDomainIs(host, ".chatgpt-team.site") ||',
    '    host === "chat.openai.com" || dnsDomainIs(host, ".chat.openai.com") ||',
    '    host === "chatgpt-staging.com" || dnsDomainIs(host, ".chatgpt-staging.com") ||',
    '    host === "statsigapi.net" || dnsDomainIs(host, ".statsigapi.net") ||',
    '    host === "api.oaistatsig.com" || dnsDomainIs(host, ".oaistatsig.com") ||',
    '    host === "api.openai.com" || host === "openai.com" || dnsDomainIs(host, ".openai.com") ||',
    '    host === "openai.org" || dnsDomainIs(host, ".openai.org")',
    '  ) {',
    `    return "PROXY 127.0.0.1:${proxyPort}";`,
    '  }',
    `  return "${fallbackReturn}";`,
    '}',
    '',
  ].join('\n');
}

function queryRegAppPath(exeName) {
  if (process.platform !== 'win32') return '';
  for (const hive of ['HKLM', 'HKCU']) {
    try {
      const out = execFileSync(
        'reg',
        ['query', `${hive}\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\${exeName}`, '/ve'],
        { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], windowsHide: true, timeout: 2000 }
      );
      const m = /REG_(?:SZ|EXPAND_SZ)\s+(.+)$/im.exec(out);
      if (m) {
        const candidate = m[1].trim().replace(/^"|"$/g, '');
        if (candidate && fs.existsSync(candidate)) return candidate;
      }
    } catch {}
  }
  return '';
}

export function detectBrowsers() {
  const candidates = [];
  const specs = [
    {
      id: 'firefox',
      family: 'firefox',
      exe: 'firefox.exe',
      paths: [
        path.join(process.env.ProgramFiles || '', 'Mozilla Firefox', 'firefox.exe'),
        path.join(process.env['ProgramFiles(x86)'] || '', 'Mozilla Firefox', 'firefox.exe'),
        path.join(process.env.LOCALAPPDATA || '', 'Mozilla Firefox', 'firefox.exe'),
      ],
    },
    {
      id: 'chrome',
      family: 'chromium',
      exe: 'chrome.exe',
      paths: [
        path.join(process.env.ProgramFiles || '', 'Google', 'Chrome', 'Application', 'chrome.exe'),
        path.join(process.env['ProgramFiles(x86)'] || '', 'Google', 'Chrome', 'Application', 'chrome.exe'),
        path.join(process.env.LOCALAPPDATA || '', 'Google', 'Chrome', 'Application', 'chrome.exe'),
      ],
    },
    {
      id: 'edge',
      family: 'chromium',
      exe: 'msedge.exe',
      paths: [
        path.join(process.env['ProgramFiles(x86)'] || '', 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
        path.join(process.env.ProgramFiles || '', 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
      ],
    },
    {
      id: 'brave',
      family: 'chromium',
      exe: 'brave.exe',
      paths: [
        path.join(process.env.ProgramFiles || '', 'BraveSoftware', 'Brave-Browser', 'Application', 'brave.exe'),
        path.join(process.env.LOCALAPPDATA || '', 'BraveSoftware', 'Brave-Browser', 'Application', 'brave.exe'),
      ],
    },
  ];

  for (const spec of specs) {
    const regPath = queryRegAppPath(spec.exe);
    const allPaths = regPath ? [regPath, ...spec.paths] : spec.paths;
    const found = allPaths.find((p) => p && fs.existsSync(p));
    if (found) {
      candidates.push({ id: spec.id, family: spec.family, path: found });
    }
  }
  return candidates;
}

export function launchChatGptBrowser(proxyPort, ca, options = {}) {
  const requested = String(options.browser || 'auto').toLowerCase().trim();
  const browsers = detectBrowsers();
  if (!browsers.length) {
    throw new Error('Не найден установленный браузер (Firefox, Chrome, Edge или Brave). Используй --proxy-only и PAC URL.');
  }

  let selected = browsers[0];
  if (requested && requested !== 'auto') {
    const match = browsers.find((b) => b.id === requested);
    if (!match) {
      throw new Error(`Браузер "${requested}" не найден. Доступны: ${browsers.map((b) => b.id).join(', ')}`);
    }
    selected = match;
  }

  const profileRoot = path.join(process.env.LOCALAPPDATA || WORK_DIR, 'codex-unlock');
  const targetUrl = options.url || 'https://chatgpt.com/';

  if (selected.family === 'chromium') {
    const userDataDir = path.join(profileRoot, `${selected.id}-profile`);
    fs.mkdirSync(userDataDir, { recursive: true });
    // Avoid Chromium's unsupported-flag infobar & anti-bot signal when Windows CurrentUser\Root already trusts our CA.
    const caTrustedInOs = isWindowsUserCaInstalled(ca.caSha1Thumbprint);
    const spkiPins = caTrustedInOs ? '' : [ca.caSpkiFingerprint, ca.leafSpkiFingerprint].filter(Boolean).join(',');
    const args = [
      `--proxy-server=http://127.0.0.1:${proxyPort}`,
      '--proxy-bypass-list=localhost;127.0.0.1;[::1];<local>',
      '--disable-quic',
      ...(spkiPins ? [`--ignore-certificate-errors-spki-list=${spkiPins}`] : []),
      `--user-data-dir=${userDataDir}`,
      '--no-first-run',
      '--no-default-browser-check',
      targetUrl,
    ];
    log('LAUNCH-BROWSER', selected.id, selected.path);
    const child = spawn(selected.path, args, {
      detached: false,
      stdio: 'ignore',
      windowsHide: false,
    });
    return { browser: selected, child, profileDir: userDataDir };
  }

  // Firefox: ensure CurrentUser\Root has CA + enterprise_roots enabled in isolated profile
  if (!isWindowsUserCaInstalled(ca.caSha1Thumbprint)) {
    console.log('Установка локального CA Codex Unlock в Windows CurrentUser\\Root — подтвердите окно безопасности Windows ("Да")...');
    const okCa = installWindowsUserCa(CA_PATH, ca.caSha1Thumbprint, log);
    if (!okCa) {
      console.log(`ВНИМАНИЕ: сертификат CA не установлен. Выполните CodexUnlock.exe --install-ca или импортируйте http://127.0.0.1:${proxyPort}/ca.pem в Firefox.`);
    }
  }
  const ffProfile = path.join(profileRoot, 'firefox-profile');
  fs.mkdirSync(ffProfile, { recursive: true });
  const userJs = [
    '// Managed by CodexUnlock for isolated chatgpt.com MITM session',
    'user_pref("network.proxy.type", 1);',
    'user_pref("network.proxy.http", "127.0.0.1");',
    `user_pref("network.proxy.http_port", ${proxyPort});`,
    'user_pref("network.proxy.ssl", "127.0.0.1");',
    `user_pref("network.proxy.ssl_port", ${proxyPort});`,
    'user_pref("network.proxy.socks", "");',
    'user_pref("network.proxy.socks_port", 0);',
    'user_pref("network.proxy.backup.ssl", "");',
    'user_pref("network.proxy.backup.ssl_port", 0);',
    'user_pref("network.proxy.share_proxy_settings", false);',
    'user_pref("network.proxy.no_proxies_on", "localhost, 127.0.0.1");',
    'user_pref("network.trr.mode", 5);',
    'user_pref("network.http.http3.enable", false);',
    'user_pref("network.http.http3.enabled", false);',
    'user_pref("security.enterprise_roots.enabled", true);',
    'user_pref("security.cert_pinning.enforcement_level", 0);',
    'user_pref("browser.shell.checkDefaultBrowser", false);',
    '',
  ].join('\n');
  fs.writeFileSync(path.join(ffProfile, 'user.js'), userJs, 'utf8');

  const args = ['-no-remote', '-profile', ffProfile, targetUrl];
  log('LAUNCH-BROWSER', selected.id, selected.path);
  const child = spawn(selected.path, args, {
    detached: false,
    stdio: 'ignore',
    windowsHide: false,
  });
  return { browser: selected, child, profileDir: ffProfile };
}
