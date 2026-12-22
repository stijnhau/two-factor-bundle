# StijnhauTwoFactorBundle

Two-factor login for Symfony apps, on top of [scheb/2fa-bundle](https://github.com/scheb/2fa): codes from an authenticator app, and recovery codes for a lost phone. Shared by [CityWars](https://github.com/stijnhau/CityWars), [Crime-Life](https://github.com/stijnhau/Crime-life) and [F1Manager](https://github.com/stijnhau/F1Manager).

scheb/2fa-bundle guards the login: until the code is in, the session has no roles. This bundle adds what every app then writes again:

| Piece | What it does |
|---|---|
| `Model\TwoFactorTrait` | The user's columns `totp_secret`, `totp_enabled` and `backup_codes`, and everything scheb asks of a user |
| `Doctrine\EncryptedTotpSecretType` | Encrypts the secret in the database (libsodium), so a stolen dump can't produce codes |
| `Service\TwoFactorSettings` | Setting up (secret, QR code as inline SVG), turning on and off, new recovery codes, asking a signed-in user for a code again |
| `Service\RecoveryCodes` | Ten one-time codes, stored as bcrypt hashes; case, dashes and spaces don't matter |
| `Security\AttemptLimiter` | One allowance of attempts per account, for login and `TwoFactorSettings::verify()` together |
| `Security\LoginRefresher` | Logs the user in again after a password or email change, without asking for a code again |
| `Event\*` | Enabled, disabled, recovery codes regenerated, recovery code used: for alert mails |
| `signed_in_user()`, `two_factor_pending()` | Twig functions, for a layout that shows nothing of the account on the challenge page |

The pages stay in the app.

## Install

```bash
composer require stijnhau/two-factor-bundle
```

Without Flex, register `Scheb\TwoFactorBundle\SchebTwoFactorBundle` and `Stijnhau\TwoFactorBundle\StijnhauTwoFactorBundle` in `config/bundles.php`.

```yaml
# config/packages/stijnhau_two_factor.yaml
stijnhau_two_factor:
    issuer: My App                                # shown in the authenticator app
    encryption_key: '%env(TOTP_ENCRYPTION_KEY)%'  # the default
    limiter: two_factor                           # a framework.rate_limiter; null: no limit
    leeway: 10                                    # seconds a code is good for before and after its time; at most 29
```

This configures `scheb_two_factor` too; the recipe's `config/packages/scheb_2fa.yaml` can go.

```yaml
# config/packages/rate_limiter.yaml
framework:
    rate_limiter:
        two_factor: { policy: sliding_window, limit: 5, interval: '15 minutes' }
```

```yaml
# config/packages/security.yaml, in the firewall
two_factor:
    auth_form_path: 2fa_login
    check_path: 2fa_login_check
    enable_csrf: true
```

See [scheb's documentation](https://symfony.com/bundles/SchebTwoFactorBundle/current/index.html) for the firewall options and the form template.

### The key

```bash
bin/console stijnhau:two-factor:generate-key
```

Keep it out of the repository, and back it up apart from the database: without it nobody with two-factor login on can log in with their app. While it's empty, `TwoFactorSettings::isAvailable()` is false.

### The user

```php
class User implements UserInterface, TwoFactorUserInterface
{
    use TwoFactorTrait;
}
```

Then make a migration. If the user has a `__serialize()`, leave out `totpSecret` and `backupCodes`: the session doesn't need them.

## The settings page

```php
$setup = $twoFactor->start($user, $session);              // ->secret, ->uri, ->qrCodeSvg()
$codes = $twoFactor->enable($user, $session, $code);      // the recovery codes: show them once
$twoFactor->verify($user, $code);                         // the app's code, or a recovery code
$codes = $twoFactor->regenerateRecoveryCodes($user);
$twoFactor->disable($user);
```

`enable()`, `disable()` and `regenerateRecoveryCodes()` trust the caller: check the password, or a code with `verify()`, first. What the user got wrong is a `TwoFactorException`, with a `reason` and a translated message (English, French, Dutch).

## The challenge page

`app.user` is already set there, for someone who has only proven they know the password. Use `signed_in_user()` in the layout instead. Recovery codes have letters: don't give the field `inputmode="numeric"` or a digits-only `pattern`.

After `$security->login()` a user with two-factor login on has to enter a code again. When that's only to keep the session after a password or email change, use `LoginRefresher::refresh()`.

## Existing hashes

Recovery codes stored as SHA-256 (of the code without dashes, or of `XXXXXXXX-XXXXXXXX`) keep working until they're replaced.

## Tests

```bash
composer install
vendor/bin/phpunit
```
