import hashlib
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from getpass import getpass
password = getpass("Введите пароль для проверки: ")


def build_session():
    retry = Retry(
        total=3,
        connect=3,
        read=3,
        backoff_factor=1,
        status_forcelist=(429, 500, 502, 503, 504),
        allowed_methods=frozenset(["GET"]),
    )
    adapter = HTTPAdapter(max_retries=retry)
    session = requests.Session()
    session.mount("https://", adapter)
    session.headers.update(
        {
            "User-Agent": "PasswordLeakChecker/1.0",
            "Add-Padding": "true",
        }
    )
    return session


def check_password_leak(password_to_check):
    sha1 = hashlib.sha1(password_to_check.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    url = f"https://api.pwnedpasswords.com/range/{prefix}"

    session = build_session()
    try:
        response = session.get(url, timeout=(5, 30))
        response.raise_for_status()
    except requests.exceptions.Timeout:
        print("Сервис pwnedpasswords отвечает слишком долго. Попробуйте позже.")
        return
    except requests.exceptions.RequestException as exc:
        print(f"Не удалось проверить пароль: {exc}")
        return
    finally:
        session.close()

    for line in response.text.splitlines():
        tail, _, count = line.partition(":")
        if tail == suffix:
            print(f"Пароль в утечках {count.strip()} раз. Необходимо срочно сменить пароль.")
            break
    else:
        print("В известных утечках пароль не найден.")


if __name__ == "__main__":
    check_password_leak(password)
