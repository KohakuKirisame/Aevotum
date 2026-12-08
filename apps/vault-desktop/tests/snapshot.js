(() => {
    const copy = document.documentElement.cloneNode(true);
    copy.querySelectorAll(
        "script,base,link[rel=modulepreload],meta[http-equiv]",
    ).forEach((n) => n.remove());
    for (const attr of ["src", "href", "srcset"])
        for (const n of copy.querySelectorAll("[" + attr + "]")) {
            const v = n.getAttribute(attr);
            if (v.includes("/assets/"))
                n.setAttribute(attr, "/assets/" + v.split("/assets/").pop());
        }
    for (const input of document.querySelectorAll("input[id]"))
        copy.querySelector("#" + input.id).setAttribute("value", input.value);
    for (const field of document.querySelectorAll("textarea[id]"))
        copy.querySelector("#" + field.id).textContent = field.value;
    const selects = copy.querySelectorAll("select");
    document
        .querySelectorAll("select")
        .forEach((el, i) =>
            Array.from(selects[i].options).forEach((o) =>
                o.toggleAttribute("selected", o.value === el.value),
            ),
        );
    copy.querySelector("title").textContent = "Aevotum Vault";
    return "<!doctype html>" + copy.outerHTML;
})();
