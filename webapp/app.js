const API_URL = "http://127.0.0.1:8001/analyze"; // your FastAPI server

const textarea = document.getElementById("emailText");
const analyzeBtn = document.getElementById("analyzeBtn");
const scoreDiv = document.getElementById("score");
const sanitizedPre = document.getElementById("sanitizedText");
const findingsList = document.getElementById("findingsList");
const errorDiv = document.getElementById("error");

analyzeBtn.addEventListener("click", async () => {
  const text = textarea.value.trim();
  errorDiv.textContent = "";
  scoreDiv.textContent = "";
  sanitizedPre.textContent = "";
  findingsList.innerHTML = "";

  if (!text) {
    errorDiv.textContent = "Please paste some email text first.";
    return;
  }

  try {
    const res = await fetch(API_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ text }),
    });

    if (!res.ok) {
      throw new Error(`Request failed with status ${res.status}`);
    }

    const data = await res.json();

    scoreDiv.textContent = `Score: ${data.score} (${data.score_label})`;
    sanitizedPre.textContent = data.sanitized_text;

    if (data.findings && data.findings.length > 0) {
      data.findings.forEach((f) => {
        const li = document.createElement("li");
        li.textContent = `[${f.type}] ${f.value} (rule: ${f.rule_name})`;
        findingsList.appendChild(li);
      });
    } else {
      const li = document.createElement("li");
      li.textContent = "No sensitive data detected.";
      findingsList.appendChild(li);
    }
  } catch (err) {
    console.error(err);
    errorDiv.textContent = "Error calling API. Is the server running on port 8001?";
  }
});
