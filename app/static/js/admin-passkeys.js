(() => {
    "use strict";
    const root = document.getElementById("passkey-controls");
    if (!root) return;
    const message = document.getElementById("passkey-message");
    const registration = root.dataset.mode === "passkeys";
    let busy = false;
    async function post(url, data) {
        const response = await fetch(url, {method: "POST", credentials: "same-origin",
            headers: {"Content-Type": "application/json", "X-CSRF-Token": root.dataset.csrf},
            body: JSON.stringify(data)});
        if (!response.ok) throw new Error("request rejected");
        return response.json();
    }
    async function ceremony(hint) {
        if (busy) return;
        busy = true;
        try {
            if (!window.isSecureContext || !window.PublicKeyCredential ||
                !PublicKeyCredential.parseCreationOptionsFromJSON ||
                !PublicKeyCredential.parseRequestOptionsFromJSON ||
                !PublicKeyCredential.prototype.toJSON) {
                message.textContent = "Usa un navegador actualizado y una conexión segura.";
                return;
            }
            const options = await post(registration ? root.dataset.registerOptions : root.dataset.authenticateOptions, {});
            const publicKey = registration ? PublicKeyCredential.parseCreationOptionsFromJSON(options)
                : PublicKeyCredential.parseRequestOptionsFromJSON(options);
            if (hint) publicKey.hints = [hint];
            const credential = registration ? await navigator.credentials.create({publicKey})
                : await navigator.credentials.get({publicKey});
            if (!credential) throw new Error("cancelled");
            const result = await post(registration ? root.dataset.registerFinish : root.dataset.authenticateFinish,
                {credential: credential.toJSON(), label: hint === "hybrid" ? "Teléfono" : hint === "client-device" ? "Este dispositivo" : "Passkey"});
            if (registration) location.reload();
            else location.assign(result.redirect);
        } catch (_) {
            message.textContent = "No se pudo completar la verificación. Intenta de nuevo o utiliza tu método de recuperación.";
        } finally { busy = false; }
    }
    root.querySelectorAll("[data-hint]").forEach(button =>
        button.addEventListener("click", () => ceremony(button.dataset.hint)));
    document.querySelectorAll("[data-revoke]").forEach(button => {
        if (button === root) return;
        button.addEventListener("click", async () => {
            if (busy || !confirm("¿Eliminar esta Passkey?")) return;
            busy = true;
            try { await post(root.dataset.revoke, {id: Number(button.dataset.revoke)}); location.reload(); }
            catch (_) { message.textContent = "No se pudo eliminar la Passkey."; }
            finally { busy = false; }
        });
    });
})();
