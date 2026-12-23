"use strict";
for (const player of document.querySelectorAll("[data-round-player]")) {
  const video = player.querySelector("video");
  const toggle = player.querySelector(".round-toggle");
  const controls = player.querySelector(".round-controls");
  const seek = controls.querySelector("input");
  const time = controls.querySelector("output");
  const error = player.querySelector(".preview-error");
  const clock = (seconds) => {
    const n = Math.max(0, Math.floor(Number.isFinite(seconds) ? seconds : 0));
    return Math.floor(n / 60) + ":" + String(n % 60).padStart(2, "0");
  };
  const sync = () => {
    const duration = Number.isFinite(video.duration) ? video.duration : 0;
    seek.disabled = duration <= 0;
    seek.value = duration ? 100 * video.currentTime / duration : 0;
    time.textContent = clock(video.currentTime) + " / " + clock(duration);
    toggle.textContent = video.paused ? "▶" : "❚❚";
    toggle.setAttribute("aria-label", video.paused ? "Воспроизвести краткое видео" : "Поставить краткое видео на паузу");
    player.classList.toggle("is-playing", !video.paused);
  };
  toggle.hidden = false;
  controls.hidden = false;
  video.controls = false;
  toggle.addEventListener("click", () => {
    if (video.paused) video.play().catch(() => { error.hidden = false; });
    else video.pause();
  });
  video.addEventListener("click", () => toggle.click());
  seek.addEventListener("input", () => {
    if (Number.isFinite(video.duration) && video.duration > 0) {
      video.currentTime = Number(seek.value) * video.duration / 100;
    }
  });
  for (const event of ["loadedmetadata", "durationchange", "timeupdate", "play", "pause", "ended"]) {
    video.addEventListener(event, sync);
  }
  video.addEventListener("error", () => { error.hidden = false; });
  sync();
}
for (const details of document.querySelectorAll("[data-youtube]")) {
  const frame = details.querySelector("iframe[data-src]");
  const load = () => {
    if (details.open) {
      if (!frame.hasAttribute("src")) frame.src = frame.dataset.src;
    } else {
      // Closing the full lesson stops playback and releases the iframe.
      frame.removeAttribute("src");
    }
  };
  details.addEventListener("toggle", load);
  load();
}
