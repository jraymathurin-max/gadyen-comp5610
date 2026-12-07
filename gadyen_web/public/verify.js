(function () {
    const params = new URLSearchParams(window.location.search);
    document.getElementById("email").value = params.get("email") || "";

    const el = document.getElementById("error-msg");
    const code = params.get("error");
    if (code === "invalid") {
        el.textContent = "That code is not correct. Please try again.";
        el.style.display = "block";
    }
})();