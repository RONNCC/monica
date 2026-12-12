<?php

declare(strict_types=1);

/*
 * SPDX-FileCopyrightText: 2016-2026 Monica Team and contributors <https://github.com/monicahq/monica/graphs/contributors>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace Tests\Feature;

use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Route;
use OpenSSLAsymmetricKey;
use PHPUnit\Framework\Attributes\Test;
use Tests\TestCase;

class CfAccessSsoTest extends TestCase
{
    use RefreshDatabase;

    private const TEAM = 'test-team.cloudflareaccess.com';

    private const KID = 'test-kid';

    private User $user;

    private OpenSSLAsymmetricKey $privateKey;

    /** @var array<string, mixed> */
    private array $jwk;

    private string $aud;

    protected function setUp(): void
    {
        parent::setUp();

        $this->user = User::factory()->create();
        $this->aud = str_repeat('ab', 32);

        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
        $details = openssl_pkey_get_details($key);
        $this->privateKey = $key;
        $this->jwk = [
            'kty' => 'RSA',
            'kid' => self::KID,
            'use' => 'sig',
            'alg' => 'RS256',
            'n' => self::base64Url($details['rsa']['n']),
            'e' => self::base64Url($details['rsa']['e']),
        ];

        config([
            'services.cloudflare_access.team_domain' => self::TEAM,
            'services.cloudflare_access.aud' => $this->aud,
            'services.cloudflare_access.emails' => $this->user->email,
        ]);

        Http::fake(['*' => Http::response(['keys' => [$this->jwk]], 200)]);

        Route::middleware('web')->get('cf-sso-probe', fn (Request $request): string => (string) ($request->user()?->email ?? 'guest'));
    }

    #[Test]
    public function a_valid_token_logs_the_user_in(): void
    {
        $this->withHeader('Cf-Access-Jwt-Assertion', $this->token())
            ->get('cf-sso-probe')
            ->assertOk()
            ->assertSee($this->user->email);

        $this->assertAuthenticatedAs($this->user);
    }

    #[Test]
    public function a_missing_header_is_a_no_op(): void
    {
        $this->get('cf-sso-probe')->assertOk()->assertSee('guest');

        $this->assertGuest();
    }

    #[Test]
    public function unconfigured_team_or_audience_is_a_no_op(): void
    {
        config(['services.cloudflare_access.team_domain' => '']);

        $this->withHeader('Cf-Access-Jwt-Assertion', $this->token())
            ->get('cf-sso-probe')
            ->assertOk()
            ->assertSee('guest');

        $this->assertGuest();
    }

    #[Test]
    public function wrong_audience_is_rejected(): void
    {
        $this->withHeader('Cf-Access-Jwt-Assertion', $this->token(['aud' => str_repeat('cd', 32)]))
            ->get('cf-sso-probe')->assertSee('guest');

        $this->assertGuest();
    }

    #[Test]
    public function wrong_issuer_is_rejected(): void
    {
        $this->withHeader('Cf-Access-Jwt-Assertion', $this->token(['iss' => 'https://other-team.cloudflareaccess.com']))
            ->get('cf-sso-probe')->assertSee('guest');

        $this->assertGuest();
    }

    #[Test]
    public function a_non_rs256_token_is_rejected(): void
    {
        $this->withHeader('Cf-Access-Jwt-Assertion', $this->token([], ['alg' => 'HS256']))
            ->get('cf-sso-probe')->assertSee('guest');

        $this->assertGuest();
    }

    #[Test]
    public function an_expired_token_is_rejected(): void
    {
        $this->withHeader('Cf-Access-Jwt-Assertion', $this->token(['exp' => time() - 3600]))
            ->get('cf-sso-probe')->assertSee('guest');

        $this->assertGuest();
    }

    #[Test]
    public function an_unknown_kid_is_rejected(): void
    {
        $this->withHeader('Cf-Access-Jwt-Assertion', $this->token([], ['kid' => 'forged-kid']))
            ->get('cf-sso-probe')->assertSee('guest');

        $this->assertGuest();
    }

    #[Test]
    public function an_allowlisted_email_without_a_monica_user_is_rejected(): void
    {
        config(['services.cloudflare_access.emails' => 'ghost@example.com']);

        $this->withHeader('Cf-Access-Jwt-Assertion', $this->token(['email' => 'ghost@example.com']))
            ->get('cf-sso-probe')->assertSee('guest');

        $this->assertGuest();
    }

    #[Test]
    public function a_verified_email_outside_the_allowlist_is_rejected(): void
    {
        $other = User::factory()->create();

        $this->withHeader('Cf-Access-Jwt-Assertion', $this->token(['email' => $other->email]))
            ->get('cf-sso-probe')->assertSee('guest');

        $this->assertGuest();
    }

    #[Test]
    public function a_token_for_a_different_user_replaces_the_session_user(): void
    {
        $other = User::factory()->create();

        $this->actingAs($other)
            ->withHeader('Cf-Access-Jwt-Assertion', $this->token())
            ->get('cf-sso-probe')
            ->assertOk()
            ->assertSee($this->user->email);

        $this->assertAuthenticatedAs($this->user);
    }

    #[Test]
    public function a_token_signed_with_another_key_is_rejected(): void
    {
        $otherKey = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);

        $this->withHeader('Cf-Access-Jwt-Assertion', $this->token([], [], $otherKey))
            ->get('cf-sso-probe')->assertSee('guest');

        $this->assertGuest();
    }

    #[Test]
    public function the_plain_email_header_alone_never_logs_anybody_in(): void
    {
        $this->withHeader('Cf-Access-Authenticated-User-Email', $this->user->email)
            ->get('cf-sso-probe')->assertSee('guest');

        $this->assertGuest();
    }

    #[Test]
    public function logout_with_a_verified_token_redirects_to_the_access_logout(): void
    {
        $this->actingAs($this->user)
            ->withHeader('Cf-Access-Jwt-Assertion', $this->token())
            ->post('/logout')
            ->assertRedirect('/cdn-cgi/access/logout');
    }

    #[Test]
    public function two_factor_is_not_bypassed(): void
    {
        $user = User::factory()->twoFactor()->create();
        config(['services.cloudflare_access.emails' => $user->email]);

        $this->withHeader('Cf-Access-Jwt-Assertion', $this->token(['email' => $user->email]))
            ->get('cf-sso-probe')
            ->assertOk()
            ->assertSee('guest');

        $this->assertGuest();
        $this->assertSame($user->id, session('twoFactor.user.id'));
    }

    /**
     * @param  array<string, mixed>  $claims
     * @param  array<string, mixed>  $header
     */
    private function token(array $claims = [], array $header = [], ?OpenSSLAsymmetricKey $key = null): string
    {
        $now = time();
        $header = array_merge(['alg' => 'RS256', 'typ' => 'JWT', 'kid' => self::KID], $header);
        $claims = array_merge([
            'iss' => 'https://'.self::TEAM,
            'aud' => $this->aud,
            'email' => $this->user->email,
            'iat' => $now - 10,
            'nbf' => $now - 10,
            'exp' => $now + 3600,
        ], $claims);

        $input = self::base64Url((string) json_encode($header)).'.'.self::base64Url((string) json_encode($claims));
        openssl_sign($input, $signature, $key ?? $this->privateKey, OPENSSL_ALGO_SHA256);

        return $input.'.'.self::base64Url($signature);
    }

    private static function base64Url(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }
}
