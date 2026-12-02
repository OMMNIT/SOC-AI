import requests


OLLAMA = "http://localhost:11434/api/generate"


def query_model(prompt):

    response = requests.post(
        OLLAMA,
        json={
            "model": "mistral",
            "prompt": prompt,
            "stream": False
        }
    )

    return response.json()["response"]