// The globe in the phone application draws at most FRAMES_PER_S pictures a second: a phone screen asks for 60 to 120 and the
// battery pays for each. Every requestAnimationFrame of the page (globe.gl draws in one) goes through one queue.
const FRAMES_PER_S = 30;

(function () {
    const native = window.requestAnimationFrame.bind(window);
    let waiting = new Map(), last = 0, next = 1, asked = false;

    function frame(t) {
        asked = false;
        // 2 ms: the screen's own frames are not perfectly regular, without it every other one would come too early
        if (t - last < 1000 / FRAMES_PER_S - 2) { ask(); return; }
        last = t;
        const now = waiting;
        waiting = new Map();
        for (const [id, fn] of now) {
            now.delete(id);
            try { fn(t); } catch (e) { console.error(e); }
        }
    }
    function ask() {
        if (!asked && waiting.size) { asked = true; native(frame); }
    }
    window.requestAnimationFrame = fn => { const id = next++; waiting.set(id, fn); ask(); return id; };
    window.cancelAnimationFrame = id => { waiting.delete(id); };
})();
