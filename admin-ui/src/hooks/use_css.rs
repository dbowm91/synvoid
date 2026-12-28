use yew::prelude::*;

/// Apply dynamic geometry through the CSSOM instead of a `style` attribute.
///
/// The admin CSP blocks style attributes and inline `<style>` elements. Runtime
/// values such as chart heights and legend colors therefore use
/// `CSSStyleDeclaration`, which is permitted by `style-src 'self'`.
///
/// Reapplying on prop changes also sizes data loaded after mount.
#[hook]
pub fn use_css_props(node: NodeRef, props: Vec<(&'static str, String)>) {
    use_effect_with(props, move |props| {
        if let Some(el) = node.cast::<web_sys::HtmlElement>() {
            for (name, value) in props.iter() {
                let _ = el.style().set_property(name, value);
            }
        } else if let Some(el) = node.cast::<web_sys::SvgElement>() {
            for (name, value) in props.iter() {
                let _ = el.style().set_property(name, value);
            }
        }
        || ()
    });
}
