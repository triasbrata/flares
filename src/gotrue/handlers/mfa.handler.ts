import { requireClaims } from "../../lib/jwt";
import type { GotrueContainer, GotrueContext } from "../container";
import { errors } from "../errors";
import { clientIp, pathParam, readJson } from "./http";

/** /factors endpoints: enrol, challenge, verify, unenrol. */
export class MfaHandler {
  constructor(private readonly ctn: GotrueContainer) {}

  /** POST /factors — enrols a TOTP factor. */
  enroll = async (c: GotrueContext) => {
    const { mfa, users, auth } = this.ctn;
    const claims = await requireClaims(auth, c.req.header("authorization"));
    const body = await readJson<{
      friendly_name?: string;
      factor_type?: string;
      issuer?: string;
    }>(c);

    const factorType = body.factor_type ?? "totp";
    if (factorType !== "totp") {
      throw errors.unprocessable("validation_failed", `Unsupported factor type: ${factorType}`);
    }

    await mfa.requireAal2ForFactorChange(claims);

    const owner = await users.loadUser(claims.sub);
    const enrolled = await mfa.enrollTotp({
      userId: claims.sub,
      friendlyName: body.friendly_name,
      accountLabel: owner.phone || owner.email || owner.id,
    });
    return c.json(enrolled);
  };

  /** POST /factors/:factorId/challenge — opens a verification window. */
  challenge = async (c: GotrueContext) => {
    const { mfa, auth } = this.ctn;
    const claims = await requireClaims(auth, c.req.header("authorization"));
    const factor = await mfa.loadFactor(claims.sub, pathParam(c, "factorId"));
    return c.json(await mfa.createChallenge(factor.id));
  };

  /**
   * POST /factors/:factorId/verify — checks a code and, on success, raises the
   * current session to aal2 and returns a freshly signed session.
   */
  verify = async (c: GotrueContext) => {
    const { mfa, sessions, rateLimit, auth } = this.ctn;
    const claims = await requireClaims(auth, c.req.header("authorization"));
    const body = await readJson<{ challenge_id?: string; code?: string }>(c);

    if (!body.challenge_id || !body.code) {
      throw errors.unprocessable("validation_failed", "A challenge_id and code are required");
    }

    // A TOTP code is only six digits; without a cap the open challenge window
    // (five minutes) is enough to brute force it. Throttle per factor and IP.
    await rateLimit.limitVerify("mfa", pathParam(c, "factorId"), clientIp(c));

    const factor = await mfa.loadFactor(claims.sub, pathParam(c, "factorId"));
    await mfa.verifyChallenge({
      factor,
      challengeId: body.challenge_id,
      code: body.code,
    });

    if (!claims.session_id) {
      throw errors.unauthorized("no_authorization", "This endpoint requires an active session");
    }

    await sessions.elevateAal2(claims.session_id);

    const sessionRow = await sessions.getSessionRow(claims.session_id);
    if (!sessionRow) throw errors.unauthorized("session_not_found", "Session not found");

    // A new access token is required: the old one still carries aal1, and it
    // stays valid until it expires.
    return c.json(await sessions.issueSession(sessionRow.token));
  };

  /** DELETE /factors/:factorId — unenrols a factor. */
  remove = async (c: GotrueContext) => {
    const { mfa, auth } = this.ctn;
    const claims = await requireClaims(auth, c.req.header("authorization"));
    const factor = await mfa.loadFactor(claims.sub, pathParam(c, "factorId"));
    await mfa.requireAal2ForFactorChange(claims);
    await mfa.deleteFactor(factor.id);
    return c.json({ id: factor.id });
  };
}
