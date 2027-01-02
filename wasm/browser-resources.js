// Loaded only by the loopback test pages, in each browser realm.
const sockets = new Set();
const timers = new Set();
window.WebSocket = class extends WebSocket {
    constructor(...args) {
        super(...args);
        sockets.add(this);
        this.addEventListener('close', () => sockets.delete(this), {once:true});
    }
};
for (const kind of ['Timeout', 'Interval']) {
    const schedule = window['set' + kind].bind(window);
    const clear = window['clear' + kind].bind(window);
    window['set' + kind] = (fn, delay, ...args) => {
        const id = schedule(function (...values) {
            if (kind === 'Timeout') timers.delete(id);
            return fn.apply(this, values);
        }, delay, ...args);
        timers.add(id);
        return id;
    };
    window['clear' + kind] = id => {
        timers.delete(id);
        clear(id);
    };
}
export function disposed() {
    return !sockets.size && !timers.size;
}
