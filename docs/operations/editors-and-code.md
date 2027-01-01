# Editors, embedded scripts and source code

The detection engines read what visitors and editors send. An editor that saves a page with a script in it, or a ticket with shell
commands in it, sends text that looks like an attack, and the request can be refused with `403`. This page says what to expect and how to
let such content through in one field without opening the rest of the site.

## What to expect with the default policy

| Content | Result |
| --- | --- |
| Articles in HTML without scripts: text, links, images, tables, lists | passes |
| `<script>` tags, and attributes such as `onclick` | refused by Cross-site scripting |
| Embedded frames | depends on the site the frame shows; players of the large video sites pass |
| Shell, PHP, SQL and other code, Markdown with commands, JSON settings with internal addresses | often refused |

Relaxed sensitivity changes little here. Exempt the field that holds the content.

## Exempt the field with the button

1. Open the application, tab **Decisions**, and open the refused request.
2. Select **Tune false positive**. A new tuning rule opens with the address and method of that request. When the decision names the field of
   the body that was refused, the rule also holds that field and every engine that refuses it.
3. Before you save, check three things: the address of the sender is your editor's, the address of the page is the one your editor saves to,
   and the field is the one that holds the text, such as `json:/content`. If you do not know the sender, do not save: the request may have
   been an attack, and it was refused.
4. Select **Save**, then save the page in the editor again.

A decision can come without the name of the field. The agent has a limited time to look for it, and skips it when many requests are refused
at once. Save the page in the editor again and open the new decision. In a body larger than 256 KB the field is never named: add it to the
rule by hand.

The rule holds for the address in it. An editor that saves each post to an address of its own, such as `/wp-json/wp/v2/posts/12` in the
WordPress block editor, is refused again on the next post. To cover them all, change the path condition to **starts with**
`/wp-json/wp/v2/posts/` before you save. The exemption then holds for every address that begins that way.

### What is no longer checked, and what still is

The engines named in the rule no longer read the value of that one field, on the requests that the rule matches. Anything they would refuse
there, an attack too, reaches the application.

Everything else is still checked. The same engines read every other field, the names of the fields, the address with its query, the headers,
the cookies and the uploads. The other engines read the whole request, that field included.

Every engine reads everything, as if there were no rule, when

- the body does not have the type that its `Content-Type` says, is broken or was not read in full,
- the field comes twice,
- another name in the same place differs from it only by case, or in a form by the characters that PHP turns into `_`.

The WAF agent must be 2.4.0 or newer. An older one keeps refusing the request, and the application shows a warning that says so.

### Addresses that answer without a login

> **Do not exempt a field on an address that anybody can send to**: comments, contact forms, sign-up and login pages, and
> `/wp-admin/admin-ajax.php`. There the sender of the exempt field can be anyone, not only your editors.

Some sites need it all the same. A technical blog whose readers post code in comments is one: a comment with a shell command or a query in
it is refused by default. The same button works there. Exempt the field that holds the comment, such as `form:comment` on
`/wp-comments-post.php`, and nothing else. Know what you accept: people without a login fill in that field, so any attack that they write
there reaches the application. Before you save

- keep the rule to **exactly** that address and field,
- check that the application cleans or escapes the comments it stores and shows,
- keep the engines that did not refuse the comment on, and turn on moderation if the application has it.

### When the decision names no field

The WAF agent does not name a field when it is older than 2.4.0, when the refused part was the address or a header, when the body is larger
than the limit, or when the content is in more than one place. Then nothing is chosen for you. Choose **one field** and type its name
(`json:/content`, `form:content` or `multipart:content`), or choose **the whole request**. The whole request is much wider: the engines you
name then read none of it on that address.

## Use a rule path instead

A rule path switches engines off for whole requests to an address, with every field, header and cookie. Use it when no field can be named.

1. Open the application, tab **Decisions**, and find the refused request. Note its path and the engine that refused it.
2. Open the tab **Config**, section **Rule paths**, and select **Add rule path**.
3. Enter the address that the editor saves to, and nothing shorter. For the WordPress block editor that is `/wp-json/wp/v2/posts`, and
   `/wp-json/wp/v2/pages` for pages. Choose **Exact** when the address never changes, **Prefix** when an id follows.
4. On the **Inspection** tab turn off the engine that refused the content, for scripts that is Cross-site scripting. Leave the others on.
5. On the **Access** tab turn on **Restrict this path by IP address** if your editors come from known addresses.
6. Save, then save the page in the editor again. Also check that an ordinary visitor page still works.

With Cross-site scripting off on an address, a script that anybody sends there reaches the application. Do this only on addresses that
accept content from signed-in editors, and never on comments, contact forms or `/wp-admin/admin-ajax.php`, which answer visitors who are
not signed in.

## Do not turn every engine off

> **Turning off all engines, or choosing "Inspection off", on an editor address opens that address to SQL injection, command injection
> and every other attack the engines stop.** WAFio then forwards the request as it is. The application is the only protection left.

This matters most where the address also answers visitors without a sign-in, or where one weak editor account is enough to reach it. If
the content you accept is source code and you cannot avoid it:

- Restrict the path to the addresses of your staff or VPN. Then turn off only the engines named in the decisions.
- Or set those engines to **Log only** on the path, and read the decisions for a week before you decide.
- Keep the login page, the comment form and the public API out of the rule. Rule paths with **Prefix** hold for everything below them.

## Check the result

Send a harmless test to the same address outside what you exempted, such as `?q=1' UNION SELECT 1,2,3--`, and expect `403`. If it
passes, the rule is too wide. For a rule path with a list of addresses, also send the content from an address that is not on it, and look at
the decision.
