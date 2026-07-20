import type { Env } from "../env";

export interface MailPayload {
  to: string;
  subject: string;
  html: string;
  text: string;
}

export interface Mailer {
  send(payload: MailPayload): Promise<void>;
}

/**
 * Writes the message to the Worker log instead of sending it. Used when no
 * sending domain is onboarded, so local development does not silently drop
 * mail — the link and code are visible in `wrangler dev` output.
 */
const consoleMailer: Mailer = {
  async send(payload) {
    console.log(
      `[mailer:console] to=${payload.to} subject=${JSON.stringify(payload.subject)}\n${payload.text}`,
    );
  },
};

/**
 * Cloudflare Email Service via the `EMAIL` binding.
 *
 * Requires the `from` domain to be onboarded first:
 *   wrangler email sending enable <domain>
 * Without that, sends fail with E_SENDER_NOT_VERIFIED.
 */
function cloudflareMailer(env: Env): Mailer {
  const binding = env.EMAIL;
  if (!binding) {
    throw new Error("MAILER_BACKEND=cloudflare but no EMAIL binding is configured");
  }
  const from = env.MAILER_FROM;
  if (!from) {
    throw new Error("MAILER_BACKEND=cloudflare but MAILER_FROM is not set");
  }

  return {
    async send(payload) {
      await binding.send({
        to: payload.to,
        from: { email: from, name: env.MAILER_FROM_NAME ?? "Auth" },
        subject: payload.subject,
        html: payload.html,
        text: payload.text,
      });
    },
  };
}

export function createMailer(env: Env): Mailer {
  return env.MAILER_BACKEND === "cloudflare" ? cloudflareMailer(env) : consoleMailer;
}

export function renderOtpEmail(args: {
  type: string;
  code: string;
  link: string;
}): { subject: string; html: string; text: string } {
  const subject =
    args.type === "recovery"
      ? "Reset your password"
      : args.type === "signup"
        ? "Confirm your email"
        : "Your sign-in link";

  const action = args.type === "recovery" ? "reset your password" : "sign in";

  const text = `Use this code to ${action}: ${args.code}\n\nOr open this link:\n${args.link}\n\nThis code expires shortly. If you did not request it, ignore this email.`;

  const html = `<p>Use this code to ${action}:</p><p style="font-size:24px;font-weight:600;letter-spacing:4px">${args.code}</p><p>Or <a href="${args.link}">click here</a>.</p><p>This code expires shortly. If you did not request it, ignore this email.</p>`;

  return { subject, html, text };
}
