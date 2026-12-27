"""The repository address parser accepts one narrow form and refuses the rest."""

import pytest

from contracts.remotes import (
    MAX_REMOTE_LENGTH,
    Remote,
    RemoteAddressError,
    parse_remote,
)

_ACCEPTED = {
    "https://github.com/agent-director/platform": "https://github.com/agent-director/platform",
    "https://github.com/agent-director/platform.git": "https://github.com/agent-director/platform.git",
    "https://github.com/agent-director/platform/": "https://github.com/agent-director/platform",
    "https://GitHub.COM/Agent/Repo": "https://github.com/Agent/Repo",
    "https://git.example.com:443/a": "https://git.example.com/a",
    "https://git.example.com:8443/a": "https://git.example.com:8443/a",
    "https://git.example.com:65535/a": "https://git.example.com:65535/a",
    "ssh://git@github.com/a/b.git": "ssh://git@github.com/a/b.git",
    "ssh://git@git.example.com:22/a": "ssh://git@git.example.com/a",
    "ssh://git@git.example.com:2222/a": "ssh://git@git.example.com:2222/a",
    "ssh://git.example.com/a": "ssh://git.example.com/a",
    "ssh://git.example.com:443/a": "ssh://git.example.com:443/a",
    "https://xn--bcher-kva.example/a": "https://xn--bcher-kva.example/a",
    "https://git.xn--p1ai/a": "https://git.xn--p1ai/a",
    "https://1.2.3.example/a": "https://1.2.3.example/a",
    "https://notlocalhost.com/a": "https://notlocalhost.com/a",
    "https://internal.example.com/a": "https://internal.example.com/a",
    "https://git.example.com/~user/a..b/.github": "https://git.example.com/~user/a..b/.github",
}

_REFUSED = [
    "",
    "github.com/a/b",
    "http://github.com/a",
    "HTTPS://github.com/a",
    "git://github.com/a",
    "file:///etc/passwd",
    "/etc/passwd",
    "ext::sh -c id",
    "https::https://github.com/a",
    # Numeric addresses in every form.
    "https://127.0.0.1/a",
    "https://10.1/a",
    "https://0x7f.1/a",
    "https://0x7f000001/a",
    "https://2130706433/a",
    "https://0177.0.0.1/a",
    "https://[::1]/a",
    "https://[::ffff:10.0.0.1]/a",
    # Names that lead inside.
    "https://localhost/a",
    "https://gitea/a",
    "https://foo.localhost/a",
    "https://nas.local/a",
    "https://metadata.google.internal/a",
    "https://METADATA.GOOGLE.INTERNAL/a",
    "https://gitea.git.svc/a",
    "https://gitea.git.svc.cluster.local/a",
    "https://nas.home.arpa/a",
    "https://1.0.0.10.in-addr.arpa/a",
    "https://github.com./a",
    # Host syntax.
    "https:///a",
    "https://.github.com/a",
    "https://git..example.com/a",
    "https://-git.example.com/a",
    "https://git-.example.com/a",
    "https://git_hub.example.com/a",
    "https://git.example.1com/a",
    "https://" + "a" * 64 + ".com/a",
    "https://" + "a." * 126 + "com/a",
    "https://bücher.example/a",
    "https://git.example。com/a",
    # Users, passwords and options.
    "https://git@github.com/a",
    "https://" + "user:pw@github.com/a",
    "ssh://" + "git:pw@github.com/a",
    "ssh://@github.com/a",
    "ssh://-oProxyCommand=x/a",
    "ssh://-oProxyCommand=x@github.com/a",
    "ssh://.git@github.com/a",
    "ssh://a@b@github.com/a",
    # Ports.
    "https://github.com:/a",
    "https://github.com:0/a",
    "https://github.com:0443/a",
    "https://github.com:65536/a",
    "https://github.com:123456/a",
    "https://github.com:-1/a",
    # Paths.
    "https://github.com",
    "https://github.com/",
    "https://github.com//a",
    "https://github.com/a//b",
    "https://github.com/a//",
    "https://github.com/./a",
    "https://github.com/a/..",
    "https://github.com/../a",
    "https://github.com/-a",
    "https://github.com/a/--upload-pack=x",
    "https://github.com/a?b=c",
    "https://github.com/a#b",
    "https://github.com/a%2e",
    "https://github.com/a\\b",
    "https://github.com\\@evil.example.com/a",
    "https://github.com/a b",
    "https://github.com/$(id)",
    "https://github.com/a'b",
    "https://github.com/a;b",
    " https://github.com/a",
    "https://github.com/a\n",
    "https://github.com/a\nb",
    "https://github.com/a\x00",
    "https://github.com/a\x7f",
    "https://github.com/é",
]


@pytest.mark.parametrize(("text", "stored"), _ACCEPTED.items())
def test_accepted_addresses_have_one_stored_form(text: str, stored: str) -> None:
    remote = parse_remote(text)
    assert str(remote) == stored
    assert parse_remote(stored) == remote


@pytest.mark.parametrize("text", _REFUSED)
def test_refused_addresses(text: str) -> None:
    with pytest.raises(RemoteAddressError):
        parse_remote(text)


def test_the_parts() -> None:
    assert parse_remote("ssh://git@Git.Example.com:2222/a/b.git/") == Remote(
        "ssh", "git", "git.example.com", 2222, "/a/b.git"
    )
    assert parse_remote("https://git.example.com/a").port == 443


@pytest.mark.parametrize("text", ["git@github.com:a/b.git", "git@10.0.0.1:a"])
def test_the_scp_form_is_refused_with_the_form_to_use(text: str) -> None:
    with pytest.raises(RemoteAddressError, match="ssh://git@host/path"):
        parse_remote(text)


def test_the_length_limit() -> None:
    prefix = "https://github.com/"
    longest = prefix + "a" * (MAX_REMOTE_LENGTH - len(prefix))
    assert str(parse_remote(longest)) == longest
    with pytest.raises(RemoteAddressError, match="at most 2048"):
        parse_remote(longest + "a")


def test_a_refusal_never_repeats_the_address() -> None:
    for text in ("https://" + "user:hunter2@github.com/a", "git@hunter2.com:a"):
        with pytest.raises(RemoteAddressError) as caught:
            parse_remote(text)
        assert "hunter2" not in str(caught.value)


@pytest.mark.parametrize(
    "parts",
    [
        ("https", None, "127.0.0.1", 443, "/a"),
        ("https", None, "GitHub.com", 443, "/a"),
        ("https", None, "github.com", 443, "/a/"),
        ("https", None, "github.com/x", 443, "/a"),
        ("https", "git", "github.com", 443, "/a"),
        ("file", None, "github.com", 443, "/a"),
        ("ssh", "-oProxyCommand=x", "github.com", 22, "/a"),
        ("https", None, "github.com", 0, "/a"),
    ],
)
def test_a_remote_built_by_hand_obeys_the_same_rules(
    parts: tuple[object, ...],
) -> None:
    with pytest.raises(RemoteAddressError):
        Remote(*parts)  # pyrefly: ignore[bad-argument-type]
