document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll(".password-wrap").forEach((wrapper) => {
    const passField = wrapper.querySelector(".password-field");
    const toggleBtn = wrapper.querySelector(".password-toggle-btn");

    const eyeClosed = wrapper.querySelector(".eye-closed");
    const eyeOpen = wrapper.querySelector(".eye-open");

    if (!passField || !toggleBtn) return;

    toggleBtn.addEventListener("click", () => {
      const show = passField.type === "password";

      passField.type = show ? "text" : "password";
      eyeClosed.style.display = show ? "none" : "block";
      eyeOpen.style.display = show ? "block" : "none";
    });
  });
});
