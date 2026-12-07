// Shows login/register errors. External file (not inline) so the
// Content-Security-Policy "script-src 'self'" can block injected inline scripts.
(function () {
    const MESSAGES = {
        "1": null, // keep the page's default text (username taken)
        "locked": "Too many failed attempts. Please wait 15 minutes and try again.",
        "rate": "Too many attempts. Please try again later.",
        "idle": "You were signed out after 10 minutes without activity. Please sign in again.",
        "policy": "Username must be 3-32 letters/digits; password must be 12-72 characters and not contain the username.",
        "email_taken": "That email is already registered. Use a different email.",
        "email": "We could not send the verification email. Check the address and try again.",
        "expired": "Your verification code expired or was cancelled. Please register again.",
        "missing": "Please fill in every field.",
        "invalid": "That code is not correct. Please try again."
    };
    const code = new URLSearchParams(window.location.search).get("error");
    const el = document.querySelector(".error-msg");
    if (!code || !el) return;
    if (Object.prototype.hasOwnProperty.call(MESSAGES, code)) {
        if (MESSAGES[code]) el.textContent = MESSAGES[code];
    } else {
        el.textContent = "Something went wrong. Please try again";
    }
    el.style.display = "block";
    window.history.replaceState({}, "", window.location.pathname);
    // The lockout and sign-out notices stay visible; other errors fade after 5 seconds.
    if (code !== "locked" && code !== "idle") {
        setTimeout(() => { el.style.display = "none"; }, 5000);
    }
})();
