"""
Checks that stop the API from starting with insecure settings.

They run when the API starts, not when settings load, so commands that
never sign tokens or serve browsers (replay, evaluate) work without them.
"""

from app.core.config import DEFAULT_SECRET_KEY, Settings

# HS256 keys shorter than the hash output (32 bytes) are weaker than the
# algorithm; PyJWT warns about them too.
MIN_SECRET_KEY_LENGTH = 32


class InsecureSettingsError(RuntimeError):
    """The settings would leave the API open to attack."""


def cors_origins(settings: Settings) -> list[str]:
    """
    The browser origins allowed to call the API.

    Returns:
        list: ALLOWED_HOSTS if it is set (the old name), else CORS_ORIGINS
    """
    if settings.ALLOWED_HOSTS is not None:
        return settings.ALLOWED_HOSTS
    return settings.CORS_ORIGINS


def insecure_settings(settings: Settings) -> list[str]:
    """
    Describe each setting that would leave the API open to attack.

    Args:
        settings: Application settings

    Returns:
        list: One message per problem, saying how to fix it; empty if none
    """
    problems = []
    if settings.SECRET_KEY == DEFAULT_SECRET_KEY:
        problems.append(
            "SECRET_KEY is the published default, so anyone can forge login tokens. "
            "Set SECRET_KEY to a random value, e.g. the output of "
            "python -c \"import secrets; print(secrets.token_urlsafe(32))\""
        )
    elif len(settings.SECRET_KEY) < MIN_SECRET_KEY_LENGTH:
        problems.append(
            f"SECRET_KEY is shorter than {MIN_SECRET_KEY_LENGTH} characters. "
            "Set it to a longer random value."
        )
    if "*" in cors_origins(settings):
        problems.append(
            "CORS origins include '*', so any website a logged-in user visits can "
            "call the API from their browser. Set CORS_ORIGINS to the dashboard's "
            "address, e.g. [\"https://ids.example.com\"]"
        )
    return problems


def check_settings(settings: Settings) -> list[str]:
    """
    Refuse insecure settings, unless DEBUG is on.

    Args:
        settings: Application settings

    Returns:
        list: The problems found, which DEBUG allowed; the caller logs them

    Raises:
        InsecureSettingsError: If there are problems and DEBUG is off
    """
    problems = insecure_settings(settings)
    if problems and not settings.DEBUG:
        raise InsecureSettingsError(
            "Refusing to start with insecure settings (set DEBUG=true to allow them "
            "on a development machine):\n- " + "\n- ".join(problems)
        )
    return problems
