using JwtInspector.Cli;

// Punto de entrada mínimo: toda la lógica está en CliApplication.RunAsync para
// que se pueda testear sin lanzar un proceso externo.
return await CliApplication.RunAsync(args, Console.Out, Console.Error, Console.In);
