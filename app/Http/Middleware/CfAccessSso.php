<?php

declare(strict_types=1);

/*
 * SPDX-FileCopyrightText: 2016-2026 Monica Team and contributors <https://github.com/monicahq/monica/graphs/contributors>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace App\Http\Middleware;

use App\Models\User;
use Closure;
use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use RuntimeException;
use stdClass;
use Symfony\Component\HttpFoundation\Response;
use Throwable;
use UnexpectedValueException;

/**
 * Cloudflare Access SSO (sgbox port of the 4.x bind-mounted middleware).
 *
 * Logs the browser into Monica as the user named by a VERIFIED Cloudflare Access JWT
 * (header Cf-Access-Jwt-Assertion), only when:
 *  - the signature is RS256 and verifies against the team JWKS, fetched over HTTPS from
 *    https://<team>/cdn-cgi/access/certs only (redirects refused, 5 s timeout), cached 6 h,
 *    refetched on an unknown kid at most once per 60 s (forged kids cannot hammer it);
 *  - aud contains the configured audience, iss === "https://<team>", exp is present, and
 *    exp/nbf/iat hold with 60 s of skew;
 *  - the email claim exactly (case-sensitive) equals an entry of the configured allowlist
 *    and an existing, active Monica user.
 * The plain Cf-Access-Authenticated-User-Email header is never read. Settings come from
 * config('services.cloudflare_access'), so cached configuration keeps working.
 *
 * Failure handling: a missing header, or unconfigured team/audience, does nothing (the
 * direct/localhost path keeps the normal password login). Any failure (bad token,
 * JWKS/DB error) is logged as a warning (reason only, never the token) and the request
 * continues to Monica's normal login: never a 500, never a lockout.
 * Session: same user already logged in -> nothing. A verified token for a different email
 * than the session user -> full logout (session invalidated) first, then login if
 * allowlisted. Login regenerates the session id (fixation) and sets no remember cookie.
 * MFA: NOT bypassed. When the user uses two-factor authentication (authenticator app or a
 * security key), this mirrors LoginController: the web guard is logged out again and the
 * challenge is armed in the session, so the two-factor screen still gates the sign-in.
 * Access counts as the password only.
 * Logout: POST /logout with a verified token is answered with a redirect to
 * /cdn-cgi/access/logout, which ends the Access session too; otherwise the next request
 * would silently log back in via Access.
 */
class CfAccessSso
{
    private const LEEWAY = 60;

    private const JWKS_KEY = 'sgbox_cf_access_jwks';

    private const JWKS_TTL = 21600;

    private const REFETCH_LOCK = 'sgbox_cf_access_jwks_refetch';

    /** @param  Closure(Request): (Response)  $next */
    public function handle(Request $request, Closure $next): Response
    {
        if (! $this->configured()) {
            return $next($request);
        }

        $jwt = $request->header('Cf-Access-Jwt-Assertion');
        $verified = false;

        if (is_string($jwt) && $jwt !== '') {
            try {
                $this->syncSession($request, $this->verifiedEmail($jwt));
                $verified = true;
            } catch (Throwable $e) {
                Log::warning('cf-access-sso: no SSO, normal Monica login applies', ['reason' => class_basename($e).': '.mb_substr($e->getMessage(), 0, 160)]);
            }
        }

        $response = $next($request);

        return $verified && $request->is('logout') ? redirect('/cdn-cgi/access/logout') : $response;
    }

    private function configured(): bool
    {
        return (string) config('services.cloudflare_access.team_domain', '') !== ''
            && (string) config('services.cloudflare_access.aud', '') !== '';
    }

    /** Verified email claim of the token (not yet allowlist-checked), or throws. */
    private function verifiedEmail(string $jwt): string
    {
        $team = (string) config('services.cloudflare_access.team_domain', '');
        $aud = (string) config('services.cloudflare_access.aud', '');

        if (! preg_match('/^[a-z0-9-]+\.cloudflareaccess\.com$/', $team) || ! preg_match('/^[0-9a-f]{64}$/', $aud)) {
            throw new RuntimeException('CF_ACCESS_TEAM_DOMAIN / CF_ACCESS_AUD missing or malformed');
        }

        $claims = self::verify($jwt, $this->jwks($team, self::kid($jwt)), $team, $aud, time());

        if (! is_string($claims->email ?? null) || $claims->email === '') {
            throw new UnexpectedValueException('no email claim (service token?)');
        }

        return $claims->email;
    }

    private function syncSession(Request $request, string $email): void
    {
        $current = Auth::user();

        if ($current !== null && $current->email === $email) {
            return;
        }

        if ($current !== null) {
            Auth::logout();
            $request->session()->invalidate();
            $request->session()->regenerateToken();
            Log::warning('cf-access-sso: Access identity differs from the Monica session user, logged out', ['user_id' => $current->id]);
        }

        /** @var list<string> $allow */
        $allow = array_filter(array_map('trim', explode(',', (string) config('services.cloudflare_access.emails', ''))));

        if (! in_array($email, $allow, true)) {
            throw new UnexpectedValueException('email not in CF_ACCESS_SSO_EMAILS');
        }

        $user = User::query()->where('email', $email)->first();

        if ($user === null || $user->email !== $email || ! $user->is_active) {
            throw new UnexpectedValueException('allowlisted email has no active Monica user');
        }

        Auth::login($user);
        $request->session()->regenerate();

        if ($user->usesTwoFactorAuthentication()) {
            // Mirror LoginController::create: Access stands in for the password only, so the
            // two-factor challenge (typed code or security key) still gates this sign-in.
            Auth::guard('web')->logout();
            $request->session()->put('twoFactor.user.id', $user->id);
            $request->session()->put('twoFactor.remember', false);
            $request->session()->forget(['twoFactor.signInMethod', 'twoFactor.provider']);
        }

        Log::info('cf-access-sso: logged in via Cloudflare Access', ['user_id' => $user->id]);
    }

    /**
     * JWKS containing $kid if obtainable; the cache is refreshed on a kid miss, at most once per 60 s.
     *
     * @return array{keys: list<array<string, mixed>>}
     */
    private function jwks(string $team, string $kid): array
    {
        $jwks = Cache::get(self::JWKS_KEY);
        $known = is_array($jwks) && in_array($kid, array_column($jwks['keys'] ?? [], 'kid'), true);

        if (! $known && Cache::add(self::REFETCH_LOCK, 1, 60)) {
            $res = Http::timeout(5)->withOptions(['allow_redirects' => false])->get('https://'.$team.'/cdn-cgi/access/certs');
            $keys = $res->successful() ? $res->json('keys') : null;

            if (is_array($keys) && $keys !== []) {
                $jwks = ['keys' => array_values($keys)];
                Cache::put(self::JWKS_KEY, $jwks, self::JWKS_TTL);
            } else {
                Log::warning('cf-access-sso: JWKS fetch failed', ['status' => $res->status()]);
            }
        }

        if (! is_array($jwks)) {
            throw new RuntimeException('no JWKS available');
        }

        return $jwks;
    }

    private static function kid(string $jwt): string
    {
        $header = json_decode(JWT::urlsafeB64Decode(explode('.', $jwt)[0] ?? ''), true);

        if (! is_array($header) || ! is_string($header['kid'] ?? null)) {
            throw new UnexpectedValueException('header has no kid');
        }

        return $header['kid'];
    }

    /**
     * Pure check (unit-tested): RS256 signature against $jwks, then iss/aud/exp.
     * firebase/php-jwt checks the signature, the kid lookup, header alg === key alg, and exp/nbf/iat.
     *
     * @param  array{keys?: list<array<string, mixed>>}  $jwks
     */
    public static function verify(string $jwt, array $jwks, string $team, string $aud, int $now): stdClass
    {
        $parts = explode('.', $jwt);
        $header = count($parts) === 3 ? json_decode(JWT::urlsafeB64Decode($parts[0]), true) : null;

        if (! is_array($header) || ($header['alg'] ?? null) !== 'RS256') {
            throw new UnexpectedValueException('not an RS256 JWT');
        }

        // Only RSA keys, each forced to RS256 (left operand of + wins): a key published with another alg cannot widen what is accepted.
        $rsa = array_values(array_filter($jwks['keys'] ?? [], fn ($k): bool => is_array($k) && ($k['kty'] ?? null) === 'RSA'));
        $rsa = array_map(fn (array $k): array => ['alg' => 'RS256'] + $k, $rsa);

        [$leeway, $ts] = [JWT::$leeway, JWT::$timestamp];
        JWT::$leeway = self::LEEWAY;
        JWT::$timestamp = $now;

        try {
            $claims = JWT::decode($jwt, JWK::parseKeySet(['keys' => $rsa]));
        } finally {
            [JWT::$leeway, JWT::$timestamp] = [$leeway, $ts];
        }

        if (($claims->iss ?? null) !== 'https://'.$team) {
            throw new UnexpectedValueException('iss mismatch');
        }

        if (! in_array($aud, is_array($claims->aud ?? null) ? $claims->aud : [$claims->aud ?? null], true)) {
            throw new UnexpectedValueException('aud mismatch');
        }

        if (! is_int($claims->exp ?? null) && ! is_float($claims->exp ?? null)) {
            throw new UnexpectedValueException('exp missing');
        }

        return $claims;
    }
}
