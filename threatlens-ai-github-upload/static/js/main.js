const scanForms = document.querySelectorAll(".scan-form");
const loadingOverlay = document.getElementById("loadingOverlay");

scanForms.forEach((form) => {
    form.addEventListener("submit", () => {
        if (loadingOverlay) {
            loadingOverlay.classList.add("active");
            loadingOverlay.setAttribute("aria-hidden", "false");
        }
    });
});

document.querySelectorAll(".risk-ring").forEach((ring) => {
    const risk = Number(ring.style.getPropertyValue("--risk")) || 0;
    ring.animate(
        [
            { background: "conic-gradient(var(--red) 0%, rgba(255, 255, 255, 0.08) 0)" },
            { background: `conic-gradient(var(--red) ${risk}%, rgba(255, 255, 255, 0.08) 0)` },
        ],
        { duration: 900, easing: "ease-out", fill: "forwards" }
    );
});

