/*
 * PyGuard C# Sample — PYG121: Cross-Site Scripting (CWE-79)
 * Detects: Response.Write, Html.Raw with dynamic content
 */

using System;
using System.Web;
using Microsoft.AspNetCore.Mvc;

public class XssSampleController : Controller
{
    // PYG121: Response.Write with user-controlled input
    public void RenderUserInput(HttpResponse response, string userInput)
    {
        response.Write("<div>" + userInput + "</div>");
    }

    // PYG121: Html.Raw — outputs unencoded HTML
    public IActionResult RenderComment(string comment)
    {
        return Content($"<p>{comment}</p>", "text/html");
    }

    // PYG121: Output.Write with dynamic content
    public void WriteOutput(string data)
    {
        Output.Write(data);
    }

    // Safe: Razor automatically encodes @Model data
    public IActionResult SafeRender()
    {
        return View();
    }
}
