export default function ({parentElement, data}) {
  const get = selector => parentElement.querySelector(selector);
  const panel = get('.console'), output = get('.output'), log = get('.log');
  const chapter = get('#chapter'), progress = get('#progress'), play = get('#play');
  const steps = data.steps;
  const pad = num => String(num).padStart(2, '0');
  const lines = [], starts = [];
  chapter.replaceChildren();
  steps.forEach(({title, lines: body}, index) => {
    starts.push(lines.length);
    const label = pad(index + 1) + ' · ' + title;
    chapter.add(new Option(label, index));
    for (const [style, text] of [['heading', '[LANGKAH ' + pad(index + 1) + ']  ' + title], ...body]) {
      const node = document.createElement('div');
      node.className = style;
      lines.push({node, text: String(text), index});
    }
  });
  starts.push(lines.length);
  progress.max = steps.length - 1;
  get('.title').textContent = 'SecureECC  /  ' + data.title;
  get('.prompt').textContent = 'ecsign  ❯  ' + data.command;
  let position = 0, elapsed = 0, last = 0, running = false, frame, follow = true;
  const speed = get('#speed');
  const done = () => position >= lines.length;
  const current = () => done() ? steps.length - 1 : lines[position].index;
  function controls() {
    const index = current();
    chapter.value = progress.value = index;
    get('.count').textContent = pad(index + 1) + ' / ' + pad(steps.length);
    get('.status').textContent = done() ? 'Selesai' : running ? 'Berjalan' : 'Dijeda';
    play.textContent = done() ? '↻ Ulangi' : running ? 'Ⅱ  Jeda' : '▶  Putar';
    get('#prev').disabled = index === 0;
    get('#next').disabled = done();
    get('#end').disabled = done();
  }
  function tick(now) {
    if (!running || !panel.isConnected) return;
    elapsed += Math.min(80, now - last) * Number(speed.value);
    last = now;
    const {node, text} = lines[position];
    if (!node.isConnected) output.append(node);
    const duration = Math.min(680, text.length * 8);
    node.textContent = text.slice(0, Math.ceil(text.length * Math.min(1, elapsed / duration)));
    if (follow) log.scrollTop = log.scrollHeight;
    if (elapsed >= duration + (node.className === 'heading' ? 470 : 210)) {
      position++;
      elapsed = 0;
      if (done()) running = false;
      controls();
    }
    if (running) frame = requestAnimationFrame(tick);
  }
  function toggle() {
    running = !running;
    cancelAnimationFrame(frame);
    if (running) {
      follow = true;
      last = performance.now();
      frame = requestAnimationFrame(tick);
    }
    controls();
  }
  // Render a complete stage while paused. Seeking never runs Python again.
  function seek(stage) {
    cancelAnimationFrame(frame);
    running = false;
    const end = starts[stage + 1] ?? lines.length;
    position = end === lines.length ? end : end - 1;
    elapsed = end === lines.length ? 0 : Infinity;
    output.replaceChildren();
    for (let i = 0; i < end; i++) {
      const line = lines[i];
      line.node.textContent = line.text;
      output.append(line.node);
    }
    follow = true;
    log.scrollTop = log.scrollHeight;
    controls();
  }
  function restart() {
    cancelAnimationFrame(frame);
    output.replaceChildren();
    position = elapsed = 0;
    running = false;
    toggle();
  }
  play.onclick = () => done() ? restart() : toggle();
  get('#prev').onclick = () => seek(Math.max(0, current() - 1));
  get('#next').onclick = () => seek(Math.min(steps.length - 1, current() + 1));
  get('#end').onclick = () => seek(steps.length - 1);
  get('#restart').onclick = restart;
  progress.oninput = () => seek(Number(progress.value));
  chapter.onchange = () => seek(Number(chapter.value));
  log.onscroll = () => { follow = log.scrollHeight - log.clientHeight - log.scrollTop < 28; };
  const resize = new ResizeObserver(() => {
    if (follow) log.scrollTop = log.scrollHeight;
  });
  resize.observe(log);
  get('#expand').onclick = () => document.fullscreenElement ? document.exitFullscreen() : panel.requestFullscreen();
  panel.onkeydown = event => {
    if (event.target === log && event.code === 'Space') {
      event.preventDefault();
      play.click();
    }
  };
  const box = panel.getBoundingClientRect();
  if (box.top < 55 || box.bottom > window.innerHeight) {
    panel.scrollIntoView({block: 'center'});
  }
  restart();
  return () => {
    resize.disconnect();
    cancelAnimationFrame(frame);
  };
}
