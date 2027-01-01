const buttons = document.querySelectorAll(".list button");

buttons.forEach(button => {
  button.hidden = false;
  button.addEventListener("click", () => {
    buttons.forEach(item => {
      item.setAttribute("aria-pressed", String(item === button));
      document.getElementById(item.getAttribute("aria-controls")).hidden = item !== button;
    });
  });
});

document.querySelector("figcaption span").hidden = false;
document.querySelector(".window").classList.add("interactive");
