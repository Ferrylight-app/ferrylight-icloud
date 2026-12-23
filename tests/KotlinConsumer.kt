import java.nio.file.Path
import org.ferrylight.icloud.Ferrylight

fun main(args: Array<String>) {
    val client = Ferrylight(Path.of(args[0]), args[1], Path.of(args[2]))
    check(client.libraries() == listOf("PrimarySync"))
    check(client.snapshot("PrimarySync", 1).contains("\"id\":\"${args[3]}\""))
    println(client.download("PrimarySync", args[3], Path.of(args[4])))
}
