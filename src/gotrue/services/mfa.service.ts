import type { Env } from "../../env";
import type { AccessTokenClaims } from "../../lib/jwt";
import { generateSecret, totpUri, verifyTotp } from "../../lib/totp";
import { errors } from "../errors";
import type { IMfaRepository, MfaFactorRow } from "../repositories/mfa.repository";

/** How long a challenge stays open. GoTrue uses five minutes. */
const CHALLENGE_TTL_MS = 5 * 60_000;

export interface GotrueFactor {
  id: string;
  friendly_name: string | null;
  factor_type: string;
  status: string;
  created_at: string;
  updated_at: string;
}

export function toGotrueFactor(row: MfaFactorRow): GotrueFactor {
  return {
    id: row.id,
    friendly_name: row.friendlyName,
    factor_type: row.factorType,
    status: row.status,
    created_at: new Date(row.createdAt).toISOString(),
    updated_at: new Date(row.updatedAt).toISOString(),
  };
}

export interface IMfaService {
  listFactors(userId: string): Promise<MfaFactorRow[]>;
  enrollTotp(args: {
    userId: string;
    friendlyName?: string;
    accountLabel: string;
  }): Promise<{
    id: string;
    type: string;
    friendly_name: string | null;
    totp: { qr_code: string; secret: string; uri: string };
  }>;
  loadFactor(userId: string, factorId: string): Promise<MfaFactorRow>;
  createChallenge(factorId: string): Promise<{ id: string; expires_at: number }>;
  verifyChallenge(args: {
    factor: MfaFactorRow;
    challengeId: string;
    code: string;
  }): Promise<void>;
  deleteFactor(factorId: string): Promise<void>;
  requireAal2ForFactorChange(claims: AccessTokenClaims): Promise<void>;
}

/** TOTP factor enrolment, challenges, and verification. */
export class MfaService implements IMfaService {
  constructor(
    private readonly cfg: Env,
    private readonly factors: IMfaRepository,
  ) {}

  listFactors(userId: string): Promise<MfaFactorRow[]> {
    return this.factors.listFactors(userId);
  }

  /**
   * Enrols a TOTP factor. The secret is returned exactly once, here — after
   * this it is only ever compared against, never handed back.
   */
  async enrollTotp(args: { userId: string; friendlyName?: string; accountLabel: string }) {
    const existing = await this.factors.listFactors(args.userId);
    if (args.friendlyName && existing.some((f) => f.friendlyName === args.friendlyName)) {
      throw errors.unprocessable(
        "mfa_factor_name_conflict",
        "A factor with this friendly name already exists",
      );
    }

    const secret = generateSecret();
    const now = new Date();
    const id = crypto.randomUUID();

    await this.factors.insertFactor({
      id,
      userId: args.userId,
      friendlyName: args.friendlyName ?? null,
      factorType: "totp",
      status: "unverified",
      secret,
      createdAt: now,
      updatedAt: now,
    });

    const issuer = new URL(this.cfg.GOTRUE_URL).hostname;
    const uri = totpUri({ secret, label: args.accountLabel, issuer });

    return {
      id,
      type: "totp",
      friendly_name: args.friendlyName ?? null,
      totp: {
        // GoTrue returns an SVG here. Rendering one would mean pulling in a QR
        // encoder; clients that need a code can build it from `uri`.
        qr_code: "",
        secret,
        uri,
      },
    };
  }

  async loadFactor(userId: string, factorId: string): Promise<MfaFactorRow> {
    const row = await this.factors.findFactor(factorId);
    // Not-found and belongs-to-someone-else answer identically, so factor ids
    // cannot be probed across accounts.
    if (!row || row.userId !== userId) {
      throw errors.notFound("mfa_factor_not_found", "MFA factor not found");
    }
    return row;
  }

  async createChallenge(factorId: string): Promise<{ id: string; expires_at: number }> {
    const now = new Date();
    const id = crypto.randomUUID();
    const expiresAt = new Date(now.getTime() + CHALLENGE_TTL_MS);

    await this.factors.insertChallenge({
      id,
      factorId,
      expiresAt,
      verifiedAt: null,
      createdAt: now,
    });

    return { id, expires_at: Math.floor(expiresAt.getTime() / 1000) };
  }

  /** Checks a code against an open challenge. */
  async verifyChallenge(args: {
    factor: MfaFactorRow;
    challengeId: string;
    code: string;
  }): Promise<void> {
    const invalid = () =>
      errors.forbidden("mfa_verification_failed", "Invalid TOTP code entered");

    const challenge = await this.factors.findChallenge(args.challengeId);
    if (!challenge) throw invalid();
    if (challenge.factorId !== args.factor.id) throw invalid();
    if (challenge.verifiedAt) throw invalid();
    if (new Date(challenge.expiresAt).getTime() <= Date.now()) {
      throw errors.forbidden("mfa_challenge_expired", "MFA challenge has expired");
    }

    const ok = await verifyTotp(args.factor.secret, args.code);
    if (!ok) throw invalid();

    if (!(await this.factors.claimChallenge(challenge.id))) throw invalid();

    if (args.factor.status !== "verified") {
      await this.factors.markFactorVerified(args.factor.id);
    }
  }

  deleteFactor(factorId: string): Promise<void> {
    return this.factors.deleteFactor(factorId);
  }

  /**
   * Guards factor management (enrol/unenrol). Once a user has a verified
   * factor, changing their factors requires an aal2 session — a stolen aal1
   * token must not be able to strip a victim's second factor. A user with no
   * verified factor yet cannot have stepped up, so enrolling their first is
   * allowed at aal1. Mirrors GoTrue's SECURITY_ENFORCE_AAL policy.
   */
  async requireAal2ForFactorChange(claims: AccessTokenClaims): Promise<void> {
    const factors = await this.factors.listFactors(claims.sub);
    const hasVerified = factors.some((f) => f.status === "verified");
    if (hasVerified && claims.aal !== "aal2") {
      throw errors.forbidden("insufficient_aal", "AAL2 session required to manage factors");
    }
  }
}
