try:
    from .app import run
except ImportError:
    from sentinel_hashguard.app import run


if __name__ == "__main__":
    run()
