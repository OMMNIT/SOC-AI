from ollama_service import query_model


PROMPT = """

You are a Senior SOC Analyst.

Analyze the log.

Return ONLY valid JSON.

Format:

{{
    "summary":"",
    "severity":"",
    "root_cause":"",
    "recommendation":""
}}

Severity must be:

LOW
MEDIUM
HIGH
CRITICAL


Log:

{log}

"""


def summarize(log):

    output = query_model(
        PROMPT.format(
            log=log
        )
    )

    return output