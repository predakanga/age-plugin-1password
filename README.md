# age-plugin-1password

An [age](https://age-encryption.org) plugin that keeps your secret keys in
1Password, using the [`op` CLI](https://developer.1password.com/docs/cli/).
Keys are post-quantum (ML-KEM-768 + X25519) by default.

## Install

Download a binary from the
[releases page](https://github.com/predakanga/age-plugin-1password/releases), or
build it with Go:

    go install github.com/predakanga/age-plugin-1password@latest

`age-plugin-1password` and `op` must both be in your `PATH`, and `op` must be
signed in (or connected to the 1Password app). Post-quantum keys need age 1.3.0
or later.

## Use

    age-plugin-1password keygen > identity.txt      # create a key in 1Password
    age-plugin-1password list > recipients.txt      # print your recipients

    age -R recipients.txt -o secret.age secret.txt  # encrypt
    age -d -i identity.txt secret.age               # decrypt

`identity.txt` contains no secrets: it only tells age to look in 1Password.
You can skip it, and use `age -d -j 1password secret.age` instead.

Recipients are standard age recipients, so encrypting with `-r` or `-R` needs
neither this plugin nor 1Password. `age -e -j 1password` also works, and
encrypts to every key with the tag.

`keygen` also accepts `--vault`, `--title`, and `--pq=false` for a classic
X25519 key. age doesn't allow a file to be encrypted to both post-quantum and
classic recipients, so it's best to give the two kinds different tags.

To use an account other than the default, set `OP_ACCOUNT`.

## Tags

Only 1Password items with the right tag are considered. The tag is, in order:

1. `--tag`
2. `$AGE_PLUGIN_1PASSWORD_TAG`
3. `age-key`

age can't pass flags on to plugins, so `keygen --tag work` and
`identity --tag work` record the tag in the identity they print. That identity
always uses that tag. Without `--tag`, the identity uses the environment
variable, or the default, at the time of decryption.

As usual in 1Password, `age-key` also matches nested tags such as `age-key/work`.

## What's stored

Each key is a Secure Note called "age encryption key DD/MM/YY", with:

| Field        | Type      | Value                                      |
| ------------ | --------- | ------------------------------------------ |
| `recipient`  | text      | `age1pq1...`, or `age1...` for classic keys |
| `secret key` | concealed | `AGE-SECRET-KEY-PQ-1...`, or `AGE-SECRET-KEY-1...` |

The title is only for you, so rename items freely. To import an existing key,
make an item with the right tag, and put the secret key in a password field.
Any field that holds an age secret key is used, regardless of its name.

age files don't say which key they are encrypted to, so decrypting fetches all
the tagged items. Secret keys are only passed to and from `op` through pipes,
and are never written to disk or put in command arguments.

## Development

Tasks are run with [just](https://just.systems):

    just check           # lint and test, as CI does
    just install         # install from this checkout
    just snapshot        # build release archives locally, needs goreleaser
    just release v0.1.0  # tag and push, which makes CI publish a release

The tests use a fake `op`, and don't touch your 1Password account.

Release archives have signed build provenance, which you can verify with:

    gh attestation verify FILE --repo predakanga/age-plugin-1password

## License

[BSD-3-Clause](LICENSE)
