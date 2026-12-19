
from ioc.database import initialize_ioc_database


def main():
    initialize_ioc_database()
    print("IOC database initialization completed.")


if __name__ == "__main__":
    main()
