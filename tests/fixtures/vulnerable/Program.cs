var builder = WebApplication.CreateBuilder(args);   // expect: RW612
builder.Services.AddCors(o => o.AddDefaultPolicy(p => p.AllowAnyOrigin()));   // expect: RW515
var app = builder.Build();
app.UseDeveloperExceptionPage();   // expect: RW610
app.MapControllers();
app.Run();
