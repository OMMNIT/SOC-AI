def get_latest_logs():

    try:

        with open(
            "../security-app/security_logs.txt",
            "r",
            encoding="utf-8"
        ) as f:

            lines = f.readlines()

        return "".join(
            lines[-20:]
        )

    except Exception as e:

        return str(e)