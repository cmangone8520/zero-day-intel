// Minimal OpenAI REST client (no SDK). The API key stays on the server.

export class NotConfiguredError extends Error {
  constructor() {
    super('OpenAI API key is not set. Add OPENAI_API_KEY to .env and restart the app.');
  }
}

export class OpenAIError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

/** Never echo anything that looks like a key, even OpenAI's own masked form. */
export const redact = (text) => String(text)
  .replace(/sk-[A-Za-z0-9_*.-]+/g, 'sk-…')
  .replace(/\b(gh[pousr]_|github_pat_)[A-Za-z0-9_]+/g, '$1…');

function matchesSchema(value, schema) {
  if (schema.type === 'string') return typeof value === 'string' && (!schema.enum || schema.enum.includes(value));
  if (schema.type === 'array') return Array.isArray(value) && value.every((item) => matchesSchema(item, schema.items));
  if (schema.type === 'object') {
    return value !== null && typeof value === 'object' && !Array.isArray(value)
      && schema.required.every((key) => Object.hasOwn(value, key))
      && Object.entries(value).every(([key, field]) => Object.hasOwn(schema.properties, key) && matchesSchema(field, schema.properties[key]));
  }
  return false;
}

export function createOpenAI({ apiKey, baseUrl, model }, fetchImpl = globalThis.fetch) {
  return {
    model,
    configured: Boolean(apiKey),
    /** Chat completion constrained to a JSON schema; returns the parsed object. */
    async chatJson({ system, user, name, schema, maxTokens = 4000, timeoutMs = 120_000 }) {
      if (!apiKey) throw new NotConfiguredError();
      let response;
      try {
        response = await fetchImpl(`${baseUrl}/chat/completions`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${apiKey}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({
            model,
            messages: [{ role: 'system', content: system }, { role: 'user', content: user }],
            response_format: { type: 'json_schema', json_schema: { name, strict: true, schema } },
            max_completion_tokens: maxTokens,
          }),
          signal: AbortSignal.timeout(timeoutMs),
        });
      } catch (e) {
        throw new OpenAIError(0, e.name === 'TimeoutError' ? 'OpenAI did not respond in time' : 'Could not reach OpenAI');
      }
      if (!response.ok) {
        let detail = '';
        try {
          detail = (await response.json())?.error?.message ?? '';
        } catch {
          // not JSON
        }
        throw new OpenAIError(response.status, redact(detail || `OpenAI returned HTTP ${response.status}`));
      }
      let data;
      try {
        data = await response.json();
      } catch {
        throw new OpenAIError(502, 'OpenAI returned an unreadable response; try again');
      }
      const choice = data?.choices?.[0];
      if (choice?.message?.refusal) throw new OpenAIError(422, `The model declined: ${redact(choice.message.refusal)}`);
      if (choice?.finish_reason === 'length') throw new OpenAIError(502, 'The model ran out of room for its answer; try again');
      let result;
      try {
        result = JSON.parse(choice?.message?.content ?? '');
      } catch {
        throw new OpenAIError(502, 'The model returned an unreadable answer; try again');
      }
      if (!matchesSchema(result, schema)) throw new OpenAIError(502, 'The model returned an answer that did not match the requested format; try again');
      return result;
    },
  };
}
