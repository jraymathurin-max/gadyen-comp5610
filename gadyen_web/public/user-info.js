(function () {
    const set = (id, text) => { document.getElementById(id).textContent = text; };

    fetch("/api/me")
        .then(r => {
            if (r.status === 401) {
                window.location.href = "/";
                return null;
            }
            return r.json();
        })
        .then(d => {
            if (!d) return;
            set("name", d.name || "Not provided");
            set("email", d.email || "Not provided");
            set("username", d.username || "");
        })
        .catch(() => {
            set("name", "Could not load");
            set("email", "");
            set("username", "");
        });
})();